"""Policy analyzers: findings with stable rule IDs, severities and remediation, plus a Zero Trust posture score."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .acl import AclResult, Space, evaluate_aces
from .evaluator import Reach, reachability
from .models import Matrix, Sgt

SEVERITIES = ("critical", "high", "medium", "low", "info")
_PENALTY = {"critical": 25, "high": 8, "medium": 3, "low": 1, "info": 0}

RULES: dict[str, tuple[str, str]] = {
    "TS001": ("critical", "Default policy (ANY->ANY) permits all traffic"),
    "TS002": ("high", "Cell effectively permits all traffic"),
    "TS003": ("medium", "Cell catch-all is PERMIT_IP (deny-list instead of allow-list)"),
    "TS004": ("medium", "Shadowed ACE can never match"),
    "TS005": ("high", "'permit ip' is not the last ACE; every following ACE is dead"),
    "TS006": ("medium", "Cell is in MONITOR mode (logged, not enforced)"),
    "TS007": ("low", "Cell is DISABLED but still carries policy"),
    "TS008": ("low", "SGACL is not used by any cell"),
    "TS009": ("info", "Security group has no explicit policy"),
    "TS010": ("high", "ACE cannot be parsed (devices may reject the SGACL)"),
    "TS011": ("info", "ACE uses a qualifier the analysis approximates"),
    "TS012": ("medium", "Cleartext / legacy management protocol permitted"),
    "TS013": ("high", "Cell references an SGACL that does not exist"),
    "TS014": ("high", "Allow-list SGACL leaks through the default policy"),
    "TS015": ("high", "Quarantined group can reach other groups"),
    "TS016": ("low", "Unrestricted intra-group (lateral) traffic"),
    "TS017": ("high", "Default policy is in MONITOR mode"),
}

_LEGACY = [
    ("tcp", 23, "Telnet"),
    ("tcp", 21, "FTP"),
    ("udp", 69, "TFTP"),
    ("tcp", 512, "rexec"),
    ("tcp", 513, "rlogin"),
    ("tcp", 514, "rsh"),
    ("udp", 161, "SNMP (confirm v3 only)"),
]
_QUARANTINE = re.compile(r"quarantin", re.I)


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    cell: str | None = None
    sgacl: str | None = None
    line: int | None = None
    sgt: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def location(self) -> str:
        if self.sgacl and self.line:
            return f"sgacl:{self.sgacl}#L{self.line}"
        if self.cell:
            return f"cell:{self.cell}"
        if self.sgacl:
            return f"sgacl:{self.sgacl}"
        if self.sgt:
            return f"sgt:{self.sgt}"
        return "matrix"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["location"] = self.location
        return d


@dataclass
class Analysis:
    matrix: Matrix
    findings: list[Finding]
    reach: dict[tuple[str, str], Reach]
    score: int
    segmented_pairs: int
    total_pairs: int

    def counts(self) -> dict[str, int]:
        c = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            c[f.severity] += 1
        return c

    def at_or_above(self, severity: str) -> list[Finding]:
        limit = SEVERITIES.index(severity)
        return [f for f in self.findings if SEVERITIES.index(f.severity) <= limit]

    def summary(self) -> dict[str, Any]:
        return {
            "posture_score": self.score,
            "grade": grade(self.score),
            "segmented_pairs": self.segmented_pairs,
            "total_pairs": self.total_pairs,
            "segmentation_ratio": round(self.segmented_pairs / self.total_pairs, 3) if self.total_pairs else 1.0,
            "findings": self.counts(),
            "sgts": len(self.matrix.tag_sgts),
            "sgacls": len(self.matrix.sgacls),
            "cells": len(self.matrix.cells),
            "source": self.matrix.source,
            "captured_at": self.matrix.captured_at,
        }


def grade(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def _f(rule_id: str, detail: str, remediation: str, **kw: Any) -> Finding:
    sev, title = RULES[rule_id]
    return Finding(rule_id, kw.pop("severity", sev), title, detail, remediation, **kw)


def all_reach(matrix: Matrix) -> dict[tuple[str, str], Reach]:
    tags = matrix.tag_sgts
    return {(s.name, d.name): reachability(matrix, s, d) for s in tags for d in tags}


def analyze(matrix: Matrix) -> Analysis:
    findings: list[Finding] = []
    by_id = matrix.sgt_by_id
    dcell = matrix.default_cell
    used_acls: set[str] = set()

    # ---- default policy
    if dcell is not None:
        used_acls.update(dcell.sgacl_ids)
        aces = [a for sid in dcell.sgacl_ids if (acl := matrix.sgacl_by_id.get(sid)) for a in acl.aces]
        res = evaluate_aces(aces)
        default_permits = res.permitted | (res.unmatched if dcell.default_rule == "PERMIT_IP" else Space.nothing())
        if default_permits.is_everything():
            findings.append(
                _f(
                    "TS001",
                    "Any traffic between groups without an explicit cell is permitted. This is a "
                    "blacklist model: new or forgotten group pairs are wide open.",
                    "Set the default egress policy catch-all to DENY_IP after confirming required flows have "
                    "explicit cells (stage it with MONITOR cells and check the logs first).",
                    cell="ANY -> ANY",
                    evidence={"default_rule": dcell.default_rule},
                )
            )
        if dcell.status == "MONITOR":
            findings.append(
                _f(
                    "TS017",
                    "The default policy only logs; nothing falling through to it is dropped.",
                    "Move the default cell to ENABLED once monitor logs are clean.",
                    cell="ANY -> ANY",
                )
            )
    else:
        findings.append(
            _f(
                "TS009",
                "No ANY->ANY default cell found in the snapshot; unmatched traffic is assumed denied.",
                "Confirm the default egress policy on ISE (Work Centers > TrustSec > Policy > Egress Policy).",
                severity="info",
                cell="ANY -> ANY",
            )
        )

    default_permissive = bool(findings and findings[0].rule_id == "TS001")

    # ---- cells
    for cell in matrix.cells:
        if cell is dcell:
            continue
        label = matrix.cell_label(cell)
        used_acls.update(cell.sgacl_ids)
        for sid in cell.sgacl_ids:
            if sid not in matrix.sgacl_by_id:
                findings.append(
                    _f(
                        "TS013",
                        f"SGACL id '{sid}' is referenced but not defined.",
                        "Remove the reference or recreate the SGACL; devices will fail to download policy.",
                        cell=label,
                    )
                )
        if cell.status == "DISABLED":
            if cell.sgacl_ids or cell.default_rule != "NONE":
                findings.append(
                    _f(
                        "TS007",
                        "The cell is ignored and the default policy applies to this pair.",
                        "Delete the cell or re-enable it; stale disabled cells hide intent.",
                        cell=label,
                    )
                )
            continue
        if cell.status == "MONITOR":
            findings.append(
                _f(
                    "TS006",
                    "Violations are logged but traffic is not dropped.",
                    "Review RBACL drop logs (monitor counters) and move the cell to ENABLED.",
                    cell=label,
                )
            )
        src, dst = by_id.get(cell.src_id), by_id.get(cell.dst_id)
        if src is None or dst is None:
            continue
        r = reachability(matrix, src, dst)
        # An allow-list cell with catch-all NONE leaks whatever the default policy permits for its unmatched traffic.
        # Fires for any non-empty leak (not only for a fully permissive default): a default of "deny tcp 23; permit ip"
        # leaks almost as much. High for a fully permissive default or a pair left permitting everything (where it
        # replaces TS002 at the same severity), low for an ICMP-only leak, medium otherwise.
        leak = Space.nothing()
        pair_space = r.permitted
        # With a MONITOR default, nothing reaching the default is dropped: everything the cell leaves *unmatched*
        # passes on the wire (traffic the ENABLED cell denies itself is still dropped). A MONITOR cell is already
        # TS006 and passes everything, so it is not double-counted here.
        monitor_default = dcell is not None and dcell.status == "MONITOR" and cell.status != "MONITOR"
        if cell.sgacl_ids and cell.default_rule == "NONE" and r.via == "cell+default":
            own = _cell_only(matrix, cell)
            if monitor_default:
                leak = own.unmatched
                pair_space = own.permitted | own.unmatched
            else:
                leak = r.permitted - own.permitted
        if not leak.is_empty():
            if default_permissive or monitor_default or pair_space.is_everything():
                # the default permits (or, in MONITOR, passes) everything, or the leak leaves the pair wide open
                severity = "high"
            elif (leak - Space(icmp=True)).is_empty():
                severity = "low"  # only ICMP leaks (a common default design): visible, but not noisy
            else:
                severity = "medium"
            via = "MONITOR-mode " if monitor_default else "permissive " if default_permissive else ""
            findings.append(
                _f(
                    "TS014",
                    f"Traffic not matched by the cell's SGACLs falls through to the {via}default policy, so this "
                    f"pair also permits: {leak.describe()}.",
                    "End the SGACL with 'deny ip log' or set the cell catch-all to DENY_IP.",
                    severity=severity,
                    cell=label,
                    evidence={"leaked": leak.to_dict(), "on_the_wire": monitor_default},
                )
            )
        elif r.permitted.is_everything():
            findings.append(
                _f(
                    "TS002",
                    "Every protocol and port is permitted for this group pair.",
                    "Replace with an allow-list SGACL of the required services ending in 'deny ip log'.",
                    cell=label,
                    evidence={"decided_by": r.via},
                )
            )
        elif cell.default_rule == "PERMIT_IP":
            findings.append(
                _f(
                    "TS003",
                    "Anything not explicitly denied is permitted.",
                    "Prefer allow-lists: permit required services, set the catch-all to DENY_IP.",
                    cell=label,
                )
            )
        if not r.permitted.is_everything():
            legacy = [f"{name} {proto}/{port}" for proto, port, name in _LEGACY if r.permitted.matches(proto, port)]
            if legacy:
                findings.append(
                    _f(
                        "TS012",
                        f"Permitted: {', '.join(legacy)}.",
                        "Use SSH/SFTP/SNMPv3; remove legacy services (often opened by broad port ranges).",
                        cell=label,
                        evidence={"services": legacy},
                    )
                )

    # ---- SGACL hygiene
    for acl in matrix.sgacls:
        aces = acl.aces
        for ace in aces:
            if ace.error:
                findings.append(
                    _f(
                        "TS010",
                        f"'{ace.raw}': {ace.error}",
                        "Fix the ACE syntax; test with 'tsagent lint'.",
                        sgacl=acl.name,
                        line=ace.line_no,
                    )
                )
            for w in ace.warnings:
                findings.append(_f("TS011", f"'{ace.raw}': {w}", "Review manually.", sgacl=acl.name, line=ace.line_no))
        valid = [a for a in aces if not a.error]
        permit_any_idx = next((i for i, a in enumerate(valid) if a.is_permit_any), None)
        if permit_any_idx is not None and permit_any_idx < len(valid) - 1:
            dead = [a.line_no for a in valid[permit_any_idx + 1 :]]
            findings.append(
                _f(
                    "TS005",
                    f"'permit ip' on line {valid[permit_any_idx].line_no} makes lines {dead} unreachable.",
                    "Remove the blanket permit or move it to the end (and prefer an explicit allow-list).",
                    sgacl=acl.name,
                    line=valid[permit_any_idx].line_no,
                    evidence={"dead_lines": dead},
                )
            )
        res = evaluate_aces(valid)
        for dead_ace, coverer in res.shadowed:
            if permit_any_idx is not None and dead_ace.line_no > valid[permit_any_idx].line_no:
                continue
            contradiction = coverer is not None and coverer.action != dead_ace.action
            by = f"line {coverer.line_no} ('{coverer.raw}')" if coverer else "a combination of earlier ACEs"
            findings.append(
                _f(
                    "TS004",
                    f"'{dead_ace.raw}' is fully covered by {by}"
                    + (
                        f"; it has the opposite action, so the intended {dead_ace.action} never happens."
                        if contradiction
                        else " and is redundant."
                    ),
                    "Reorder (more specific ACEs first) or delete the dead ACE.",
                    severity="medium" if contradiction or coverer is None else "low",
                    sgacl=acl.name,
                    line=dead_ace.line_no,
                )
            )
        if acl.id not in used_acls:
            findings.append(
                _f(
                    "TS008",
                    "Unused SGACLs add review burden and can be attached by mistake.",
                    "Delete it or document why it is kept.",
                    sgacl=acl.name,
                )
            )

    # ---- group-level
    reach = all_reach(matrix)
    referenced = {c.src_id for c in matrix.cells} | {c.dst_id for c in matrix.cells}
    for sgt in matrix.tag_sgts:
        if sgt.id not in referenced:
            findings.append(
                _f(
                    "TS009",
                    f"SGT {sgt.name} ({sgt.value}) appears in no cell; all its traffic is governed by the default policy.",
                    "Define explicit cells for the group's required flows.",
                    sgt=sgt.name,
                )
            )
        if _QUARANTINE.search(sgt.name):
            exposed = sorted(
                d for (s, d), r in reach.items() if s == sgt.name and d != sgt.name and not r.enforced_permitted.is_empty()
            )
            if exposed:
                findings.append(
                    _f(
                        "TS015",
                        f"{sgt.name} can send traffic to {len(exposed)} group(s): "
                        f"{', '.join(exposed[:10])}{'...' if len(exposed) > 10 else ''}.",
                        "Deny all from the quarantine group except remediation services "
                        "(e.g. DNS/DHCP/posture/remediation servers).",
                        sgt=sgt.name,
                        evidence={"destinations": exposed},
                    )
                )
    lateral = sorted(s for (s, d), r in reach.items() if s == d and r.enforced_permitted.is_everything())
    if lateral:
        findings.append(
            _f(
                "TS016",
                f"{len(lateral)} group(s) allow any traffic between their own members: "
                f"{', '.join(lateral[:12])}{'...' if len(lateral) > 12 else ''}.",
                "Add intra-group cells for groups whose members should not talk to each other (IoT, PCI, guests, quarantine).",
                evidence={"groups": lateral},
            )
        )

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.rule_id, f.location))
    segmented = sum(1 for r in reach.values() if not r.enforced_permitted.is_everything())
    penalty = sum(_PENALTY[f.severity] for f in findings)
    score = 100 * 100 / (100 + penalty)  # diminishing: 0 findings = 100, 100 penalty points = 50
    if reach:
        # weight in the share of group pairs that are actually segmented on the wire
        score *= 0.5 + 0.5 * segmented / len(reach)
    score = round(score)
    return Analysis(matrix, findings, reach, score, segmented, len(reach))


def _cell_only(matrix: Matrix, cell: Any) -> AclResult:
    """The cell's own SGACLs evaluated alone (no catch-all, no default)."""
    aces = [a for sid in cell.sgacl_ids if (acl := matrix.sgacl_by_id.get(sid)) for a in acl.aces]
    return evaluate_aces(aces)


def who_can_reach(matrix: Matrix, dst: Sgt, protocol: str | None = None, port: int | None = None) -> list[dict[str, Any]]:
    out = []
    for src in matrix.tag_sgts:
        r = reachability(matrix, src, dst)
        space = r.enforced_permitted
        if space.is_empty():
            continue
        if protocol and not space.matches(protocol, port):  # 'ip' means any traffic (Space.matches)
            continue
        out.append(
            {"src": src.name, "value": src.value, "permitted": space.describe(), "decided_by": r.via, "monitor_mode": r.monitor}
        )
    return out


def blast_radius(matrix: Matrix, src: Sgt) -> list[dict[str, Any]]:
    out = []
    for dst in matrix.tag_sgts:
        r = reachability(matrix, src, dst)
        if not r.enforced_permitted.is_empty():
            out.append(
                {
                    "dst": dst.name,
                    "value": dst.value,
                    "permitted": r.enforced_permitted.describe(),
                    "decided_by": r.via,
                    "monitor_mode": r.monitor,
                }
            )
    return out


def sgt_summary(matrix: Matrix, sgt: Sgt) -> dict[str, Any]:
    return {
        "name": sgt.name,
        "value": sgt.value,
        "hex": f"0x{sgt.value:04X}",
        "description": sgt.description,
        "outbound_cells": sum(1 for c in matrix.cells if c.src_id == sgt.id),
        "inbound_cells": sum(1 for c in matrix.cells if c.dst_id == sgt.id),
    }
