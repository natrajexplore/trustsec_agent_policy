import json

import pytest
import yaml

from trustsec_agent.analyzers import analyze, blast_radius, who_can_reach
from trustsec_agent.diff import apply_change, diff, simulate
from trustsec_agent.evaluator import evaluate_flow, reachability
from trustsec_agent.intent import check_intents
from trustsec_agent.models import Matrix, PolicyError
from trustsec_agent.report import as_json, markdown, sarif
from trustsec_agent.sample import SAMPLE_INTENTS, enterprise_demo


@pytest.fixture
def m():
    return enterprise_demo()


def flow(m, s, d, proto, port=None):
    return evaluate_flow(m, m.sgt(s), m.sgt(d), proto, port)


def test_sgt_lookup(m):
    assert m.sgt("employees").value == 4
    assert m.sgt(14).name == "PCI_Servers"
    assert m.sgt("0x000E").name == "PCI_Servers"
    with pytest.raises(PolicyError):
        m.sgt("Nope")


def test_explicit_cell_allow_and_deny(m):
    v = flow(m, "Employees", "PCI_Servers", "tcp", 1433)
    assert v.action == "permit" and v.steps[-1].ace.line_no == 2
    v = flow(m, "Employees", "PCI_Servers", "tcp", 22)
    assert v.action == "deny" and "deny ip log" in v.explanation


def test_no_cell_falls_to_default(m):
    v = flow(m, "Guests", "PCI_Servers", "tcp", 443)
    assert v.action == "permit" and v.steps[-1].stage == "default"


def test_monitor_mode_passes_on_wire(m):
    v = flow(m, "Developers", "Production_Servers", "tcp", 22)
    assert v.action == "deny" and v.enforced_action == "permit"
    r = reachability(m, m.sgt("Developers"), m.sgt("Production_Servers"))
    assert r.monitor and r.enforced_permitted.is_everything() and not r.permitted.is_everything()


def test_disabled_cell_ignored(m):
    v = flow(m, "Contractors", "Production_Servers", "tcp", 22)
    assert v.action == "permit" and "DISABLED" in v.explanation


def test_catch_all_none_falls_through(m):
    r = reachability(m, m.sgt("IoT_Devices"), m.sgt("Production_Servers"))
    assert r.via == "cell+default" and r.permitted.is_everything()


def test_default_deny_matrix(m):
    m2 = apply_change(m, {"type": "set_default", "default_rule": "DENY_IP"})
    assert flow(m2, "Guests", "PCI_Servers", "tcp", 443).action == "deny"
    r = reachability(m2, m2.sgt("IoT_Devices"), m2.sgt("Production_Servers"))
    assert r.permitted.describe() == "tcp/443 udp/123"


def test_analyzer_findings(m):
    a = analyze(m)
    rules = {f.rule_id for f in a.findings}
    assert {
        "TS001",
        "TS002",
        "TS004",
        "TS005",
        "TS006",
        "TS007",
        "TS008",
        "TS010",
        "TS012",
        "TS013",
        "TS014",
        "TS015",
        "TS016",
    } <= rules
    assert a.findings[0].severity == "critical"
    assert 0 < a.score < 50
    assert a.total_pairs == len(m.tag_sgts) ** 2


def test_clean_matrix_scores_high(m):
    clean = apply_change(m, {"type": "set_default", "default_rule": "DENY_IP"})
    for ch in [
        {"type": "set_sgacl", "name": "POS_Payments", "content": "permit tcp dst eq 443\ndeny ip log"},
        {"type": "set_sgacl", "name": "Broken_ACL", "content": "permit tcp dst eq 443\ndeny ip"},
    ]:
        clean = apply_change(clean, ch)
    assert analyze(clean).score > analyze(m).score + 30


def test_intents(m):
    results = {r.id: r for r in check_intents(m, yaml.safe_load(SAMPLE_INTENTS)["intents"])}
    assert not results["ZT-01"].passed
    assert results["ZT-04"].passed
    assert not results["ZT-06"].passed
    fixed = apply_change(m, {"type": "set_default", "default_rule": "DENY_IP"})
    fixed = apply_change(fixed, {"type": "set_sgacl", "name": "POS_Payments", "content": "permit tcp dst eq 443\ndeny ip"})
    r2 = {r.id: r for r in check_intents(fixed, yaml.safe_load(SAMPLE_INTENTS)["intents"])}
    assert r2["ZT-01"].passed and r2["ZT-03"].passed and r2["ZT-06"].passed


def test_intent_validation(m):
    with pytest.raises(ValueError, match="exactly one"):
        check_intents(m, [{"id": "x", "from": "Guests", "to": "PCI_Servers"}])
    with pytest.raises(ValueError, match="unknown SGT"):
        check_intents(m, [{"id": "x", "from": "Ghosts", "to": "PCI_Servers", "deny": "any"}])


def test_simulation_reports_exposure(m):
    _, d = simulate(m, [{"type": "set_cell", "src": "Contractors", "dst": "PCI_Servers", "sgacls": ["PCI_Allowed"]}])
    delta = next(a for a in d.access if a.src == "Contractors" and a.dst == "PCI_Servers")
    assert delta.newly_permitted.describe() == "tcp/1433" and delta.newly_denied.describe() == "tcp/80"
    assert d.exposure_increased


def test_simulation_rejects_bad_input(m):
    with pytest.raises(ValueError):
        apply_change(m, {"type": "set_cell", "src": "Guests", "dst": "PCI_Servers", "default_rule": "ALLOW"})
    with pytest.raises(PolicyError):
        apply_change(m, {"type": "set_cell", "src": "Guests", "dst": "PCI_Servers", "sgacls": ["Nope"]})
    with pytest.raises(ValueError):
        apply_change(m, {"type": "explode"})


def test_diff_no_changes(m):
    assert not diff(m, m.copy()).has_changes


def test_snapshot_roundtrip(tmp_path, m):
    p = tmp_path / "m.json"
    m.save(p)
    m2 = Matrix.load(p)
    assert m2.to_dict() == m.to_dict()
    data = json.loads(p.read_text())
    data["schema"] = "other"
    p.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="schema"):
        Matrix.load(p)


def test_hand_authored_snapshot_by_names():
    m = Matrix.from_dict(
        {
            "schema": "trustsec-matrix/v1",
            "sgts": [
                {"id": "a", "name": "A", "value": 10},
                {"id": "b", "name": "B", "value": 11},
                {"id": "any", "name": "ANY", "value": 65535},
            ],
            "sgacls": [{"id": "w", "name": "Web", "content": "permit tcp dst eq 443\ndeny ip"}],
            "cells": [
                {"src": "A", "dst": "B", "sgacls": ["Web"], "default_rule": "DENY_IP"},
                {"src": "ANY", "dst": "ANY", "default_rule": "DENY_IP"},
            ],
        }
    )
    assert evaluate_flow(m, m.sgt("A"), m.sgt("B"), "tcp", 443).action == "permit"
    assert evaluate_flow(m, m.sgt("B"), m.sgt("A"), "tcp", 443).action == "deny"


def test_who_can_reach_and_blast_radius(m):
    srcs = {r["src"] for r in who_can_reach(m, m.sgt("PCI_Servers"), "tcp", 1433)}
    assert "Employees" in srcs and "Contractors" not in srcs
    dsts = {r["dst"] for r in blast_radius(m, m.sgt("Quarantined_Systems"))}
    assert "Production_Servers" not in dsts and "Employees" in dsts


def test_reports(m):
    a = analyze(m)
    ir = check_intents(m, yaml.safe_load(SAMPLE_INTENTS)["intents"])
    md = markdown(a, ir)
    assert "Zero Trust posture" in md and "ZT-01" in md and "Effective access matrix" in md
    js = json.loads(as_json(a, ir))
    assert js["summary"]["findings"]["critical"] == 1
    sf = json.loads(sarif(a, "matrix.json", ir))
    assert sf["version"] == "2.1.0"
    results = sf["runs"][0]["results"]
    assert any(r["ruleId"] == "TSI" for r in results) and any(r["ruleId"] == "TS001" for r in results)
    rule_ids = {r["id"] for r in sf["runs"][0]["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rule_ids for r in results)


# ---------------------------------------------------------------- hardening (2026-11-21)


def test_must_allow_ip_requires_all_traffic(m):
    # An allow-list cell (tcp/443, catch-all DENY_IP) permits some traffic only, so "must allow everything" must fail.
    m2 = apply_change(
        m, {"type": "set_cell", "src": "Guests", "dst": "PCI_Servers", "sgacls": ["Web_Only"], "default_rule": "DENY_IP"}
    )
    r = check_intents(m2, [{"id": "X", "from": "Guests", "to": "PCI_Servers", "must_allow": ["ip"]}])
    assert r[0].passed is False and r[0].violations[0]["blocked_required_services"] == ["ip"]


def test_intent_single_string_service_and_ranges(m):
    r = check_intents(m, [{"id": "S", "from": "IoT_Devices", "to": "Production_Servers", "allow_only": "tcp/443"}])
    assert r[0].passed is False  # also permits udp/123 (and more through the permissive default)
    r = check_intents(m, [{"id": "R", "from": "Guests", "to": "PCI_Servers", "deny": "tcp/1-1024"}])
    assert r[0].passed is False and r[0].violations[0]["unexpectedly_permitted"] == "tcp/1-1024"
    with pytest.raises(ValueError, match="intent B"):
        check_intents(m, [{"id": "B", "from": "Guests", "to": "PCI_Servers", "deny": 22}])
    with pytest.raises(ValueError, match="severity"):
        check_intents(m, [{"id": "V", "from": "Guests", "to": "PCI_Servers", "deny": "any", "severity": "urgent"}])


def test_intent_any_uppercase_is_wildcard(m):
    r = check_intents(m, [{"id": "W", "from": "ANY", "to": "PCI_Servers", "deny": "any"}])
    assert r[0].checked_pairs == len(m.tag_sgts) - 1  # self pair skipped for wildcards


def test_intent_pass_with_unparseable_ace_carries_caveat(m):
    content = "permit tcp dst eq 443\npermit tcp dst eqq 22\ndeny ip"
    m2 = apply_change(m, {"type": "set_sgacl", "name": "Web_Only", "content": content})
    m2 = apply_change(m2, {"type": "set_cell", "src": "Guests", "dst": "PCI_Servers", "sgacls": ["Web_Only"]})
    r = check_intents(m2, [{"id": "C", "from": "Guests", "to": "PCI_Servers", "allow_only": ["tcp/443"]}])
    assert r[0].passed and any("unparseable" in c and "line 2" in c for c in r[0].caveats)
    assert "pass (with caveats)" in markdown(analyze(m2), r)


def test_diff_reports_access_of_new_groups(m):
    from trustsec_agent.models import Sgt

    after = m.copy()
    after.sgts.append(Sgt("rogue-id", "Rogue", 999))
    d = diff(m, after)
    # the default policy is PERMIT_IP, so the new group can reach every group: that is new exposure
    assert d.exposure_increased and d.sgts_added == ["Rogue"]
    assert any(a.src == "Rogue" and a.dst == "PCI_Servers" and a.after == "all traffic" for a in d.access)


def test_apply_change_validation(m):
    with pytest.raises(ValueError, match="default_rule"):
        apply_change(m, {"type": "set_default", "default_rule": "PERMIT"})
    with pytest.raises(ValueError, match="ANY"):
        apply_change(m, {"type": "set_cell", "src": "ANY", "dst": "PCI_Servers", "sgacls": []})
    with pytest.raises(ValueError, match="missing field"):
        apply_change(m, {"type": "set_cell", "src": "Guests"})
    with pytest.raises(ValueError, match="list"):
        simulate(m, {"type": "set_default"})


def test_ts014_fires_for_partially_permissive_default(m):
    # default: everything except telnet. IoT's allow-list cell (catch-all NONE) still leaks the rest.
    m2 = apply_change(m, {"type": "set_sgacl", "name": "Telnet_Block", "content": "deny tcp dst eq 23\npermit ip"})
    m2 = apply_change(m2, {"type": "set_default", "default_rule": "DENY_IP", "sgacls": ["Telnet_Block"]})
    f = [x for x in analyze(m2).findings if x.rule_id == "TS014" and x.cell == "IoT_Devices -> Production_Servers"]
    assert f and f[0].severity == "medium"
    assert f[0].evidence["leaked"]["tcp"] == "0-22,24-442,444-65535"


def test_who_can_reach_ip_means_any(m):
    assert len(who_can_reach(m, m.sgt("PCI_Servers"), "ip")) == len(who_can_reach(m, m.sgt("PCI_Servers")))


def test_snapshot_validation_rejects_ambiguity(m):
    data = m.to_dict()
    dup = json.loads(json.dumps(data))
    dup["cells"].append(dict(dup["cells"][0]))
    with pytest.raises(ValueError, match="duplicate cell"):
        Matrix.from_dict(dup)
    bad = json.loads(json.dumps(data))
    bad["cells"][0]["status"] = "ENABLE"
    with pytest.raises(ValueError, match="status"):
        Matrix.from_dict(bad)
    ghost = json.loads(json.dumps(data))
    ghost["cells"][0].pop("src_id")
    ghost["cells"][0]["src"] = "Ghost"
    with pytest.raises(ValueError, match="unknown SGT"):
        Matrix.from_dict(ghost)
    with pytest.raises(ValueError, match="sgts"):
        Matrix.from_dict({"schema": "trustsec-matrix/v1", "sgts": None, "sgacls": [], "cells": []})


def test_index_invalidation_after_apply_change(m):
    before = reachability(m, m.sgt("Employees"), m.sgt("PCI_Servers")).permitted.describe()
    after = apply_change(m, {"type": "set_sgacl", "name": "PCI_Allowed", "content": "permit tcp dst eq 8443\ndeny ip"})
    assert reachability(after, after.sgt("Employees"), after.sgt("PCI_Servers")).permitted.describe() == "tcp/8443"
    assert reachability(m, m.sgt("Employees"), m.sgt("PCI_Servers")).permitted.describe() == before  # original untouched
    m.cells.remove(m.cell(m.sgt("Employees"), m.sgt("PCI_Servers")))  # list mutation is detected automatically
    assert m.cell(m.sgt("Employees"), m.sgt("PCI_Servers")) is None


# ---------------------------------------------------------------- review findings (2026-11-22)


def _tiny(default_aces, cell_aces, cell_rule="NONE", ip_version="IP_AGNOSTIC"):
    from trustsec_agent.models import Cell, Sgacl, Sgt

    sgts = [Sgt("a", "A", 2), Sgt("b", "B", 3), Sgt("any", "ANY", 65535)]
    acls = [Sgacl("d", "Default_ACL", default_aces), Sgacl("c", "Cell_ACL", cell_aces, ip_version=ip_version)]
    cells = [Cell("dc", "any", "any", ["d"], "NONE"), Cell("ab", "a", "b", ["c"], cell_rule)]
    return Matrix(sgts, acls, cells)


def test_ts014_stays_high_when_pair_permits_everything():
    # default: everything but telnet (no TS001); cell A->B permits only telnet, catch-all NONE => A->B gets all traffic
    m = _tiny("deny tcp dst eq 23\npermit ip", "permit tcp dst eq 23")
    assert reachability(m, m.sgt("A"), m.sgt("B")).permitted.is_everything()
    f = [x for x in analyze(m).findings if x.cell == "A -> B" and x.rule_id in ("TS002", "TS014")]
    assert [x.severity for x in f] == ["high"]


def test_deny_of_one_other_protocol_does_not_deny_all_other_ip():
    m = _tiny("deny ip", "deny gre\npermit ip", cell_rule="DENY_IP")
    assert reachability(m, m.sgt("A"), m.sgt("B")).permitted.is_everything()  # ESP/OSPF/PIM still pass
    assert flow(m, "A", "B", "esp").action == "permit"
    r = check_intents(m, [{"id": "E", "from": "A", "to": "B", "deny": ["esp"]}])
    assert r[0].passed is False and r[0].caveats


def test_ip_version_scoped_deny_is_narrowed():
    # IPv4-only 'deny ip' with catch-all PERMIT_IP: IPv6 traffic is permitted by the catch-all on the device
    m = _tiny("deny ip", "deny ip", cell_rule="PERMIT_IP", ip_version="IPV4")
    r = reachability(m, m.sgt("A"), m.sgt("B"))
    assert r.permitted.is_everything() and any("approximated" in c for c in r.caveats)
    assert any(f.rule_id == "TS011" and "IPV4-only" in f.detail for f in analyze(m).findings)


def test_source_port_qualifier_emits_ts011():
    m = _tiny("deny ip", "deny tcp src eq 80\npermit ip", cell_rule="DENY_IP")
    assert any(f.rule_id == "TS011" and "source-port" in f.detail for f in analyze(m).findings)


def test_intent_work_limits(m):
    many = [{"id": f"I{n}", "from": "*", "to": "*", "deny": "tcp/22"} for n in range(3)]
    with pytest.raises(ValueError, match="too many intents"):
        check_intents(m, many, max_intents=2)
    with pytest.raises(ValueError, match="group pairs"):
        check_intents(m, many, max_pairs=300)
    assert len(check_intents(m, many)) == 3  # unlimited for trusted callers (CLI), memoized


def test_ts014_icmp_only_leak_is_low():
    # default permits only ICMP; cell A->B allow-lists tcp/443 with catch-all NONE => only ICMP leaks
    m = _tiny("permit icmp\ndeny ip", "permit tcp dst eq 443")
    f = [x for x in analyze(m).findings if x.rule_id == "TS014" and x.cell == "A -> B"]
    assert f and f[0].severity == "low" and f[0].evidence["leaked"]["summary"] == "icmp"


def test_ts014_monitor_default_judged_on_the_wire():
    # default would deny everything, but it is in MONITOR mode: everything the cell doesn't match passes on the wire
    # the cell's own deny (tcp/22) is still dropped by the ENABLED cell, so it is not part of the leak
    m = _tiny("deny ip", "permit tcp dst eq 443\ndeny tcp dst eq 22")
    m.default_cell.status = "MONITOR"
    f = [x for x in analyze(m).findings if x.rule_id == "TS014" and x.cell == "A -> B"]
    assert f and f[0].severity == "high" and f[0].evidence["on_the_wire"] is True
    assert f[0].evidence["leaked"]["tcp"] == "0-21,23-442,444-65535"
