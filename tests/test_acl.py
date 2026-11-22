import pytest

from trustsec_agent.acl import (
    ALL_PORTS,
    Space,
    evaluate_aces,
    first_match,
    normalize,
    parse_ace,
    parse_service,
    parse_sgacl,
    subtract,
)


def test_range_math():
    assert normalize([(5, 10), (1, 4), (20, 30), (25, 40)]) == ((1, 10), (20, 40))
    assert subtract(ALL_PORTS, ((443, 443),)) == ((0, 442), (444, 65535))
    assert subtract(((1, 10),), ((1, 10),)) == ()


@pytest.mark.parametrize(
    "line,proto,ports",
    [
        ("permit tcp dst eq 443", "tcp", ((443, 443),)),
        ("permit tcp dst eq 80 443 8080", "tcp", ((80, 80), (443, 443), (8080, 8080))),
        ("permit udp dst range 16384 32767", "udp", ((16384, 32767),)),
        ("deny tcp dst gt 1023", "tcp", ((1024, 65535),)),
        ("deny tcp dst lt 1024", "tcp", ((0, 1023),)),
        ("permit tcp dst neq 23", "tcp", ((0, 22), (24, 65535))),
        ("permit tcp dst eq https", "tcp", ((443, 443),)),
        ("PERMIT TCP DST EQ 22 LOG", "tcp", ((22, 22),)),
    ],
)
def test_parse_ports(line, proto, ports):
    ace = parse_ace(line, 1)
    assert ace.error is None
    assert ace.protocol == proto and ace.dst_ports == ports


@pytest.mark.parametrize(
    "line,err",
    [
        ("allow tcp dst eq 443", "permit/deny"),
        ("permit tcp dst eqq 443", "unknown port operator"),
        ("permit tcp dst eq 70000", "out of range"),
        ("permit tcp dst range 100 10", "inverted"),
        ("permit icmp dst eq 1", "only valid for tcp/udp"),
        ("permit foo", "unknown protocol"),
        ("permit tcp dst eq 443 banana", "unexpected token"),
    ],
)
def test_parse_errors(line, err):
    assert err in parse_ace(line, 1).error


def test_log_and_icmp_qualifier_warning():
    ace = parse_ace("permit icmp echo log", 1)
    assert ace.error is None and ace.log and ace.warnings
    assert ace.space == Space(icmp=True)


def test_first_match_semantics_and_shadowing():
    aces = parse_sgacl("permit tcp dst range 1 1024\ndeny tcp dst eq 443\npermit udp dst eq 53\ndeny ip log")
    assert first_match(aces, "tcp", 443).line_no == 1  # earlier permit wins
    res = evaluate_aces(aces)
    assert [a.line_no for a, _ in res.shadowed] == [2]
    assert res.shadowed[0][1].line_no == 1
    assert res.permitted == Space(tcp=((1, 1024),), udp=((53, 53),))
    assert res.unmatched.is_empty()


def test_combined_shadowing_without_single_coverer():
    aces = parse_sgacl("permit tcp dst range 1 500\ndeny tcp dst range 501 1000\npermit tcp dst range 400 600")
    res = evaluate_aces(aces)
    assert res.shadowed[0][0].line_no == 3 and res.shadowed[0][1] is None


def test_source_qualified_deny_is_conservative():
    aces = parse_sgacl("deny tcp src eq 22\npermit tcp dst eq 22")
    res = evaluate_aces(aces)
    assert res.permitted.matches("tcp", 22)  # src-qualified deny does not hide exposure


def test_comments_and_blank_lines_ignored():
    aces = parse_sgacl("! web\n\npermit tcp dst eq 443\nremark end\ndeny ip")
    assert [a.line_no for a in aces] == [3, 5]


def test_parse_service():
    assert parse_service("tcp/443") == ("tcp", 443)
    assert parse_service("UDP/53") == ("udp", 53)
    assert parse_service("ssh") == ("tcp", 22)
    assert parse_service("snmp") == ("udp", 161)
    assert parse_service("icmp") == ("icmp", None)
    with pytest.raises(ValueError):
        parse_service("icmp/8")
    with pytest.raises(ValueError):
        parse_service("tcp/99999")


def test_space_describe():
    assert Space.everything().describe() == "all traffic"
    assert Space(tcp=((22, 22), (443, 443))).describe() == "tcp/22,443"
    assert (Space.everything() - Space(tcp=ALL_PORTS)).describe() == "udp/any icmp other-ip"


# ---------------------------------------------------------------- hardening (2026-11-21)


def test_numeric_protocols_match_as_named_protocols():
    # 'permit 6' is TCP on the wire; modelling it as other-ip would hide all TCP exposure.
    assert evaluate_aces(parse_sgacl("permit 6\ndeny ip")).permitted.describe() == "tcp/any"
    assert evaluate_aces(parse_sgacl("permit 17 dst eq 53\ndeny ip")).permitted.describe() == "udp/53"
    assert evaluate_aces(parse_sgacl("permit 1\ndeny ip")).permitted.describe() == "icmp"
    assert evaluate_aces(parse_sgacl("permit 47\ndeny ip")).permitted.describe() == "other-ip"
    assert parse_ace("permit 256", 1).error and parse_ace("permit 300", 1).error


def test_icmp_qualified_deny_does_not_count_as_denying():
    # 'deny icmp echo' only drops echo; echo-reply etc. still reach the following 'permit ip'.
    res = evaluate_aces(parse_sgacl("deny icmp echo\npermit ip"))
    assert res.permitted.describe() == "all traffic"
    assert parse_sgacl("deny icmp echo")[0].warnings
    # a qualified ICMP permit still over-reports (permits all ICMP)
    assert evaluate_aces(parse_sgacl("permit icmp echo\ndeny ip")).permitted.describe() == "icmp"


def test_empty_port_specs_are_errors():
    for line in ("permit tcp dst lt 0", "permit udp dst gt 65535", "permit tcp dst range 10 5", "permit tcp dst eq ²"):
        assert parse_ace(line, 1).error, line


def test_space_matches_ip_means_any_traffic():
    assert Space(udp=((53, 53),)).matches("ip") and not Space.nothing().matches("ip")


def test_parse_service_space_ranges_and_protocols():
    from trustsec_agent.acl import parse_service_space

    assert parse_service_space("tcp/8000-8080").describe() == "tcp/8000-8080"
    assert parse_service_space("tcp").describe() == "tcp/any"
    assert parse_service_space("any").is_everything() and parse_service_space("ip").is_everything()
    assert parse_service_space("ssh").describe() == "tcp/22"
    for bad in ("tcp/9-1", "tcp/1-70000", "icmp/8", "tcp/abc", 443):
        with pytest.raises(ValueError):
            parse_service_space(bad)


def test_protocol_zero_is_conservative():
    assert evaluate_aces(parse_sgacl("permit 0\ndeny ip")).permitted.is_everything()
    assert evaluate_aces(parse_sgacl("deny 0\npermit ip")).permitted.is_everything()
    assert parse_sgacl("permit 0")[0].warnings


def test_safe_name_rejects_trailing_newline():
    from trustsec_agent.acl import is_valid_name

    assert is_valid_name("Web_Only") and not is_valid_name("Web_Only\n") and not is_valid_name("a b")
