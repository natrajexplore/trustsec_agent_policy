"""SGACL (role-based ACL) parsing and traffic-space arithmetic.

An SGACL is an ordered list of ACEs such as:

    permit tcp dst eq 443
    permit udp dst range 16384 32767
    deny tcp src eq 22 log
    deny ip

Each ACE is turned into a *traffic space*: per protocol, the set of
destination ports it matches. With spaces we can answer exactly which
traffic an SGACL permits under first-match semantics, find ACEs that can
never match (shadowed) and compute permit/deny deltas between versions.

Modelling notes (deliberately conservative for security analysis):
* Source-port qualifiers narrow an ACE. A source-qualified *permit* is
  treated as permitting its whole destination space (may over-report
  exposure); a source-qualified *deny* is treated as denying nothing for
  reachability purposes (never under-reports exposure). Both are surfaced.
* ICMP type qualifiers (echo, echo-reply, ...) are treated as "all ICMP".
* "ip" matches every protocol; other numeric/named IP protocols are
  grouped as "other".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_PORT = 65535
PROTOCOLS = ("tcp", "udp", "icmp", "other")
_NAMED_PORTS = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "dns": 53,
    "tftp": 69,
    "www": 80,
    "http": 80,
    "kerberos": 88,
    "pop3": 110,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-ss": 139,
    "snmp": 161,
    "snmptrap": 162,
    "ldap": 389,
    "https": 443,
    "smb": 445,
    "syslog": 514,
    "ldaps": 636,
    "ms-sql": 1433,
    "mssql": 1433,
    "rdp": 3389,
    "radius": 1812,
}
_OTHER_PROTOCOLS = {"igmp", "gre", "esp", "ahp", "pim", "ospf", "eigrp", "nos", "pcp"}
# IANA protocol numbers that the device matches as the named protocol (`permit 6` is `permit tcp`).
_NUMERIC_PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
_UDP_NAMED = ("tftp", "snmp", "snmptrap", "ntp", "syslog", "radius", "netbios-ns")

Ranges = tuple[tuple[int, int], ...]
ALL_PORTS: Ranges = ((0, MAX_PORT),)
NO_PORTS: Ranges = ()


# ----------------------------------------------------------------------------- range math


def normalize(ranges: list[tuple[int, int]] | Ranges) -> Ranges:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted((max(0, a), min(MAX_PORT, b)) for a, b in ranges if a <= b):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return tuple(out)


def union(a: Ranges, b: Ranges) -> Ranges:
    return normalize(list(a) + list(b))


def intersect(a: Ranges, b: Ranges) -> Ranges:
    out = []
    for lo1, hi1 in a:
        for lo2, hi2 in b:
            lo, hi = max(lo1, lo2), min(hi1, hi2)
            if lo <= hi:
                out.append((lo, hi))
    return normalize(out)


def subtract(a: Ranges, b: Ranges) -> Ranges:
    result = list(a)
    for blo, bhi in b:
        nxt = []
        for lo, hi in result:
            if bhi < lo or blo > hi:
                nxt.append((lo, hi))
                continue
            if lo < blo:
                nxt.append((lo, blo - 1))
            if hi > bhi:
                nxt.append((bhi + 1, hi))
        result = nxt
    return normalize(result)


def contains(ranges: Ranges, port: int) -> bool:
    return any(lo <= port <= hi for lo, hi in ranges)


def fmt_ranges(ranges: Ranges) -> str:
    if ranges == ALL_PORTS:
        return "any"
    if not ranges:
        return "none"
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)


# ----------------------------------------------------------------------------- traffic space


@dataclass(frozen=True)
class Space:
    """A set of traffic: destination port ranges for tcp/udp, and flags for icmp/other."""

    tcp: Ranges = NO_PORTS
    udp: Ranges = NO_PORTS
    icmp: bool = False
    other: bool = False

    @classmethod
    def everything(cls) -> Space:
        return cls(ALL_PORTS, ALL_PORTS, True, True)

    @classmethod
    def nothing(cls) -> Space:
        return cls()

    def is_empty(self) -> bool:
        return not (self.tcp or self.udp or self.icmp or self.other)

    def is_everything(self) -> bool:
        return self == Space.everything()

    def __or__(self, o: Space) -> Space:
        return Space(union(self.tcp, o.tcp), union(self.udp, o.udp), self.icmp or o.icmp, self.other or o.other)

    def __and__(self, o: Space) -> Space:
        return Space(intersect(self.tcp, o.tcp), intersect(self.udp, o.udp), self.icmp and o.icmp, self.other and o.other)

    def __sub__(self, o: Space) -> Space:
        return Space(subtract(self.tcp, o.tcp), subtract(self.udp, o.udp), self.icmp and not o.icmp, self.other and not o.other)

    def covers(self, o: Space) -> bool:
        return (o - self).is_empty()

    def matches(self, protocol: str, port: int | None = None) -> bool:
        """Does any traffic of `protocol` (and `port`, if given) fall in this space? `ip` means any traffic at all."""
        protocol = protocol.lower()
        if protocol == "ip":
            return not self.is_empty()
        if protocol in ("tcp", "udp"):
            ranges = self.tcp if protocol == "tcp" else self.udp
            return bool(ranges) if port is None else contains(ranges, port)
        if protocol == "icmp":
            return self.icmp
        return self.other

    def describe(self) -> str:
        if self.is_everything():
            return "all traffic"
        if self.is_empty():
            return "nothing"
        parts = []
        if self.tcp:
            parts.append(f"tcp/{fmt_ranges(self.tcp)}")
        if self.udp:
            parts.append(f"udp/{fmt_ranges(self.udp)}")
        if self.icmp:
            parts.append("icmp")
        if self.other:
            parts.append("other-ip")
        return " ".join(parts)

    def to_dict(self) -> dict[str, object]:
        return {
            "tcp": fmt_ranges(self.tcp),
            "udp": fmt_ranges(self.udp),
            "icmp": self.icmp,
            "other": self.other,
            "summary": self.describe(),
        }


def parse_service(text: str) -> tuple[str, int | None]:
    """'tcp/443', 'udp/53', 'icmp', 'ssh' -> (protocol, port)."""
    if not isinstance(text, str):
        raise ValueError(f"service must be a string like tcp/443, got {text!r}")
    t = text.strip().lower()
    if "/" in t:
        proto, port = t.split("/", 1)
        if proto not in ("tcp", "udp"):
            raise ValueError(f"service '{text}': only tcp/udp take a port")
        if port in _NAMED_PORTS:
            p = _NAMED_PORTS[port]
        elif port.isascii() and port.isdigit():
            p = int(port)
        else:
            raise ValueError(f"invalid port in service '{text}'")
        if not 0 <= p <= MAX_PORT:
            raise ValueError(f"port out of range in '{text}'")
        return proto, p
    if t in ("icmp", "ip", "other") or t in _OTHER_PROTOCOLS:
        return ("other" if t in _OTHER_PROTOCOLS else t), None
    if t in _NAMED_PORTS:
        return ("udp" if t in _UDP_NAMED else "tcp"), _NAMED_PORTS[t]
    raise ValueError(f"cannot parse service '{text}' (use tcp/443, udp/53, icmp)")


def parse_service_space(text: str) -> Space:
    """Intent service spec -> Space. Accepts everything parse_service does plus port ranges and whole protocols.

    'tcp/443', 'udp/53', 'tcp/8000-8080', 'tcp' (all TCP), 'udp', 'icmp', 'gre'/'other', 'ip'/'any' (everything), 'ssh'.
    """
    if not isinstance(text, str):
        raise ValueError(f"service must be a string like tcp/443, got {text!r}")
    t = text.strip().lower()
    if t in ("any", "all", "*"):
        return Space.everything()
    if t in ("tcp", "udp"):
        return service_space(t, None)
    if "/" in t:
        proto, port = t.split("/", 1)
        if "-" in port and proto in ("tcp", "udp"):
            lo_s, hi_s = port.split("-", 1)
            try:
                lo, hi = _port(lo_s), _port(hi_s)
            except ValueError as exc:
                raise ValueError(f"service '{text}': {exc}") from exc
            if lo > hi:
                raise ValueError(f"service '{text}': range is inverted")
            ranges = ((lo, hi),)
            return Space(tcp=ranges) if proto == "tcp" else Space(udp=ranges)
    return service_space(*parse_service(text))


def service_space(protocol: str, port: int | None) -> Space:
    if protocol == "ip":
        return Space.everything()
    if protocol in ("tcp", "udp"):
        ranges = ALL_PORTS if port is None else ((port, port),)
        return Space(tcp=ranges) if protocol == "tcp" else Space(udp=ranges)
    if protocol == "icmp":
        return Space(icmp=True)
    return Space(other=True)


# ----------------------------------------------------------------------------- ACE parsing


@dataclass
class Ace:
    line_no: int
    raw: str
    action: str = ""
    protocol: str = ""
    dst_ports: Ranges = ALL_PORTS
    # True when the ACE matches only part of its destination space (src port, ICMP type on a deny, established,
    # match-all). A narrowed permit is still counted as permitting (may over-report); a narrowed deny is not counted
    # as denying (never under-reports). The name is kept for API compatibility.
    src_qualified: bool = False
    log: bool = False
    error: str | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def space(self) -> Space:
        """Traffic this ACE matches (destination view)."""
        if self.error:
            return Space.nothing()
        if self.protocol == "ip":
            return Space.everything()
        if self.protocol == "tcp":
            return Space(tcp=self.dst_ports)
        if self.protocol == "udp":
            return Space(udp=self.dst_ports)
        if self.protocol == "icmp":
            return Space(icmp=True)
        return Space(other=True)

    @property
    def is_permit_any(self) -> bool:
        return self.action == "permit" and self.protocol == "ip" and not self.src_qualified and not self.error


def _port(tok: str) -> int:
    if tok.isascii() and tok.isdigit():
        v = int(tok)
    elif tok in _NAMED_PORTS:
        v = _NAMED_PORTS[tok]
    else:
        raise ValueError(f"invalid port '{tok}'")
    if not 0 <= v <= MAX_PORT:
        raise ValueError(f"port {v} out of range")
    return v


def _port_spec(tokens: list[str], i: int) -> tuple[Ranges, int]:
    """Parse 'eq 80 443' / 'range 1 1024' / 'gt 1023' / 'lt 1024' / 'neq 23' starting at tokens[i]."""
    op = tokens[i]
    i += 1
    if op == "eq":
        ports = []
        while i < len(tokens) and ((tokens[i].isascii() and tokens[i].isdigit()) or tokens[i] in _NAMED_PORTS):
            ports.append(_port(tokens[i]))
            i += 1
        if not ports:
            raise ValueError("'eq' needs at least one port")
        return normalize([(p, p) for p in ports]), i
    if op == "range":
        if i + 1 >= len(tokens):
            raise ValueError("'range' needs two ports")
        lo, hi = _port(tokens[i]), _port(tokens[i + 1])
        if lo > hi:
            raise ValueError(f"range {lo} {hi} is inverted")
        return ((lo, hi),), i + 2
    if op in ("gt", "lt", "neq"):
        if i >= len(tokens):
            raise ValueError(f"'{op}' needs a port")
        p = _port(tokens[i])
        if op == "gt":
            ranges = normalize([(p + 1, MAX_PORT)])
        elif op == "lt":
            ranges = normalize([(0, p - 1)])
        else:
            ranges = normalize([(0, p - 1), (p + 1, MAX_PORT)])
        if not ranges:
            raise ValueError(f"'{op} {p}' matches no port")
        return ranges, i + 1
    raise ValueError(f"unknown port operator '{op}'")


def parse_ace(line: str, line_no: int) -> Ace:
    ace = Ace(line_no=line_no, raw=line.strip())
    tokens = line.strip().lower().split()
    try:
        if not tokens:
            raise ValueError("empty ACE")
        if tokens[0] not in ("permit", "deny"):
            raise ValueError(f"ACE must start with permit/deny, got '{tokens[0]}'")
        ace.action = tokens[0]
        if len(tokens) < 2:
            raise ValueError("missing protocol")
        proto = tokens[1]
        if proto in ("ip", "tcp", "udp", "icmp"):
            ace.protocol = proto
        elif proto in _OTHER_PROTOCOLS:
            ace.protocol = "other"
        elif proto.isascii() and proto.isdigit():
            number = int(proto)
            if not 0 <= number <= 255:
                raise ValueError(f"IP protocol number {number} out of range 0-255")
            if number == 0:
                # platforms differ (some treat 0 as 'ip', others as HOPOPT): take the conservative reading
                ace.protocol = "ip" if ace.action == "permit" else "other"
                ace.warnings.append("protocol 0 is platform-dependent; a permit is treated as 'ip', a deny as narrowed")
            else:
                # 6/17/1 are TCP/UDP/ICMP on the wire: modelling them as "other" would under-report exposure.
                ace.protocol = _NUMERIC_PROTOCOLS.get(number, "other")
        else:
            raise ValueError(f"unknown protocol '{proto}'")
        if ace.protocol == "other" and ace.action == "deny":
            # The model has one bucket for all non-TCP/UDP/ICMP protocols. Denying one of them (gre, esp, 50, ...)
            # must not count as denying all of them, or 'deny gre; permit ip' would hide permitted ESP/OSPF/PIM.
            ace.src_qualified = True
            if not ace.warnings:
                ace.warnings.append(f"'deny {proto}' covers one protocol of the other-IP group; not counted as denying it")
        i = 2
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("src", "dst"):
                if ace.protocol not in ("tcp", "udp"):
                    raise ValueError(f"'{tok}' port qualifier is only valid for tcp/udp")
                if i + 1 >= len(tokens):
                    raise ValueError(f"'{tok}' needs a port operator")
                ranges, i = _port_spec(tokens, i + 1)
                if tok == "dst":
                    ace.dst_ports = ranges
                else:
                    ace.src_qualified = True
                    ace.warnings.append(
                        "source-port qualifier narrows the match; "
                        + (
                            "a permit is treated as permitting its whole destination space"
                            if ace.action == "permit"
                            else "a deny is not counted as denying"
                        )
                    )
                continue
            if tok == "log":
                ace.log = True
            elif tok in ("match-all", "established"):
                ace.warnings.append(f"keyword '{tok}' narrows the match; analysis treats it as matching all flows")
                if ace.action == "deny":
                    ace.src_qualified = True  # conservative: a narrowed deny is not counted as denying
            elif ace.protocol == "icmp":
                if ace.action == "deny":
                    ace.warnings.append(f"ICMP qualifier '{tok}' narrows the deny; analysis does not count it as denying ICMP")
                    ace.src_qualified = True  # conservative: a narrowed deny is not counted as denying
                else:
                    ace.warnings.append(f"ICMP qualifier '{tok}' treated as all ICMP")
            else:
                raise ValueError(f"unexpected token '{tok}'")
            i += 1
    except ValueError as exc:
        ace.error = str(exc)
    return ace


def parse_sgacl(content: str) -> list[Ace]:
    aces = []
    for n, line in enumerate(content.splitlines(), 1):
        if line.strip() and not line.strip().startswith(("!", "#", "remark")):
            aces.append(parse_ace(line, n))
    return aces


@dataclass
class AclResult:
    """Outcome of running traffic through an ordered ACE list."""

    permitted: Space
    denied: Space
    unmatched: Space
    shadowed: list[tuple[Ace, Ace | None]]  # (dead ACE, first earlier ACE that fully covers it, if a single one does)


def evaluate_aces(aces: list[Ace], start: Space | None = None) -> AclResult:
    remaining = start if start is not None else Space.everything()
    permitted, denied = Space.nothing(), Space.nothing()
    seen: list[Ace] = []
    shadowed: list[tuple[Ace, Ace | None]] = []
    matched_so_far = Space.nothing()
    for ace in aces:
        if ace.error:
            continue
        space = ace.space
        if matched_so_far.covers(space):
            coverer = next((a for a in seen if a.space.covers(space) and not a.src_qualified), None)
            shadowed.append((ace, coverer))
        hit = remaining & space
        if ace.action == "permit":
            permitted = permitted | hit
            remaining = remaining - hit
        elif not ace.src_qualified:
            denied = denied | hit
            remaining = remaining - hit
        if not ace.src_qualified:
            matched_so_far = matched_so_far | space
        seen.append(ace)
    return AclResult(permitted, denied, remaining, shadowed)


def first_match(aces: list[Ace], protocol: str, port: int | None) -> Ace | None:
    for ace in aces:
        if ace.error:
            continue
        if ace.space.matches(protocol, port):
            if ace.action == "deny" and ace.src_qualified:
                continue
            return ace
    return None


_SAFE_NAME = re.compile(r"^[A-Za-z0-9_]+$")


def is_valid_name(name: str) -> bool:
    return isinstance(name, str) and bool(_SAFE_NAME.fullmatch(name))
