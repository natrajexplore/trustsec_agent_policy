"""A realistic brownfield TrustSec matrix for demos, docs and tests.

Uses the SGTs that ship with Cisco ISE plus an IoT group, and a mix of good
and bad policy that a real migration from a flat network typically shows.
"""

from __future__ import annotations

import uuid

from .models import Cell, Matrix, Sgacl, Sgt

_NS = uuid.UUID("6f1d4c2e-6b0a-4c3e-9a51-7b1e0c9d2a10")


def _id(kind: str, name: str) -> str:
    return str(uuid.uuid5(_NS, f"{kind}:{name}"))


SGTS = [
    ("Unknown", 0, "Unknown group"),
    ("TrustSec_Devices", 2, "TrustSec network devices"),
    ("Network_Services", 3, "DNS, DHCP, NTP, posture and remediation servers"),
    ("Employees", 4, "Corporate employees"),
    ("Contractors", 5, "Third-party contractors"),
    ("Guests", 6, "Guest Wi-Fi users"),
    ("Developers", 8, "Software developers"),
    ("Auditors", 9, "Internal and external auditors"),
    ("Point_of_Sale_Systems", 10, "Store POS terminals"),
    ("Production_Servers", 11, "Production application servers"),
    ("Development_Servers", 12, "Development servers"),
    ("PCI_Servers", 14, "Cardholder data environment"),
    ("BYOD", 15, "Personal devices"),
    ("Domain_Controllers", 16, "Active Directory domain controllers"),
    ("IoT_Devices", 20, "Building management and IoT sensors"),
    ("Quarantined_Systems", 255, "Non-compliant endpoints"),
    ("ANY", 65535, "Any group"),
]

SGACLS = {
    "Permit_IP": "permit ip",
    "Deny_IP": "deny ip",
    "Deny_IP_Log": "deny ip log",
    "Web_Only": "permit tcp dst eq 443\npermit tcp dst eq 80\ndeny ip log",
    "PCI_Allowed": "permit tcp dst eq 443\npermit tcp dst eq 1433\ndeny ip log",
    "AD_Services": (
        "permit tcp dst eq 88\npermit udp dst eq 88\npermit tcp dst eq 389\npermit tcp dst eq 636\n"
        "permit tcp dst eq 445\npermit udp dst eq 53\npermit tcp dst eq 53\npermit tcp dst eq 135\n"
        "permit tcp dst range 49152 65535\ndeny ip log"
    ),
    "Legacy_Mgmt": "permit tcp dst eq 22\npermit tcp dst eq 23\npermit udp dst eq 161\ndeny ip",
    "Audit_Read": "permit tcp dst range 1 1024\npermit tcp dst eq 443\ndeny udp dst eq 53\npermit udp\ndeny ip",
    "IoT_Mgmt": "permit tcp dst eq 443\npermit udp dst eq 123",
    "POS_Payments": "permit tcp dst eq 443\npermit ip\ndeny tcp dst eq 22",
    "Remediation_Only": "permit udp dst eq 53\npermit udp dst eq 67\npermit tcp dst eq 8443\ndeny ip log",
    "Broken_ACL": "permit tcp dst eqq 443\ndeny ip",
    "Old_Unused": "permit tcp dst eq 3389\ndeny ip",
}

# (src, dst, sgacls, default_rule, status)
CELLS = [
    ("ANY", "ANY", [], "PERMIT_IP", "ENABLED"),
    ("Employees", "Production_Servers", ["Web_Only"], "DENY_IP", "ENABLED"),
    ("Employees", "Domain_Controllers", ["AD_Services"], "NONE", "ENABLED"),
    ("Employees", "PCI_Servers", ["PCI_Allowed"], "DENY_IP", "ENABLED"),
    ("Contractors", "PCI_Servers", ["Web_Only"], "DENY_IP", "ENABLED"),
    ("Contractors", "Development_Servers", ["Legacy_Mgmt"], "DENY_IP", "ENABLED"),
    ("Developers", "Development_Servers", ["Permit_IP"], "NONE", "ENABLED"),
    ("Developers", "Production_Servers", ["Web_Only"], "DENY_IP", "MONITOR"),
    ("Auditors", "PCI_Servers", ["Audit_Read"], "DENY_IP", "ENABLED"),
    ("IoT_Devices", "Production_Servers", ["IoT_Mgmt"], "NONE", "ENABLED"),
    ("Point_of_Sale_Systems", "PCI_Servers", ["POS_Payments"], "DENY_IP", "ENABLED"),
    ("BYOD", "Production_Servers", ["Broken_ACL"], "DENY_IP", "ENABLED"),
    ("Guests", "Production_Servers", ["Deny_IP_Log"], "DENY_IP", "ENABLED"),
    ("Quarantined_Systems", "Network_Services", ["Remediation_Only"], "DENY_IP", "ENABLED"),
    ("Quarantined_Systems", "Production_Servers", ["Deny_IP"], "DENY_IP", "ENABLED"),
    ("Contractors", "Production_Servers", ["Web_Only"], "DENY_IP", "DISABLED"),
]


def enterprise_demo() -> Matrix:
    sgts = [Sgt(_id("sgt", n), n, v, d) for n, v, d in SGTS]
    acls = [Sgacl(_id("sgacl", n), n, c) for n, c in SGACLS.items()]
    by_name = {s.name: s.id for s in sgts}
    acl_id = {a.name: a.id for a in acls}
    cells = [
        Cell(
            _id("cell", f"{s}:{d}"),
            by_name[s],
            by_name[d],
            [acl_id[a] for a in acls_],
            rule,
            status,
            name=f"{s}-{d}" if s != "ANY" else "Default egress rule",
        )
        for s, d, acls_, rule, status in CELLS
    ]
    # a cell pointing at an SGACL that was deleted on ISE
    cells.append(
        Cell(
            _id("cell", "Auditors:Production_Servers"),
            by_name["Auditors"],
            by_name["Production_Servers"],
            ["00000000-dead-beef-0000-000000000000"],
            "DENY_IP",
            "ENABLED",
            name="Auditors-Production_Servers",
        )
    )
    return Matrix(sgts, acls, cells, source="sample:enterprise-demo", captured_at="2026-11-20T00:00:00+00:00")


SAMPLE_INTENTS = """\
intents:
  - id: ZT-01
    description: Guests and BYOD must never reach the cardholder data environment
    from: [Guests, BYOD]
    to: PCI_Servers
    deny: any
  - id: ZT-02
    description: Quarantined endpoints may only reach remediation services
    from: Quarantined_Systems
    to: "*"
    allow_only: [udp/53, udp/67, tcp/8443]
  - id: ZT-03
    description: IoT may only use HTTPS and NTP towards production
    from: IoT_Devices
    to: Production_Servers
    allow_only: [tcp/443, udp/123]
  - id: ZT-04
    description: Employees must be able to authenticate against AD
    from: Employees
    to: Domain_Controllers
    must_allow: [tcp/88, udp/88, tcp/389, udp/53]
  - id: ZT-05
    description: No group may use Telnet anywhere
    from: "*"
    to: "*"
    deny: [tcp/23]
  - id: ZT-06
    description: POS terminals may only use HTTPS to PCI
    from: Point_of_Sale_Systems
    to: PCI_Servers
    allow_only: [tcp/443]
"""
