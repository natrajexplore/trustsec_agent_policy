"""Effective policy evaluation for a source/destination SGT pair.

Semantics (Cisco ISE egress policy):
1. If an ENABLED or MONITOR cell exists for (src, dst), its SGACLs are applied
   in order, first match wins.
2. Traffic not matched by any ACE hits the cell's final catch-all rule
   (PERMIT_IP / DENY_IP). With catch-all NONE it falls through to the
   default policy (the ANY -> ANY cell).
3. If there is no cell, or the cell is DISABLED, the default policy applies.
4. The default cell is evaluated the same way; if its catch-all is NONE (or no
   default cell exists) the remaining traffic is treated as denied, matching
   the implicit deny at the end of an SGACL on enforcing devices.

MONITOR cells are evaluated for what they *would* enforce, but flagged:
on the wire, monitor mode logs instead of dropping, so the real exposure is
"all traffic" until the cell is moved to ENABLED.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .acl import Ace, Space, evaluate_aces, first_match
from .models import Cell, Matrix, Sgacl, Sgt


@dataclass
class Step:
    stage: str  # "cell" | "default"
    cell: Cell | None
    sgacl: Sgacl | None = None
    ace: Ace | None = None
    note: str = ""


@dataclass
class Reach:
    """Traffic a source group can send to a destination group."""

    src: Sgt
    dst: Sgt
    permitted: Space
    enforced_permitted: Space  # what actually passes on the wire (monitor => everything)
    via: str  # "cell" | "default" | "cell+default"
    monitor: bool = False
    disabled_cell: bool = False
    missing_sgacls: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Reasons this answer may differ from the device: unparseable ACEs (excluded), approximated ACEs, missing SGACLs.
    caveats: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src.name,
            "dst": self.dst.name,
            "permitted": self.permitted.to_dict(),
            "effective_on_wire": self.enforced_permitted.to_dict(),
            "decided_by": self.via,
            "monitor_mode": self.monitor,
            "cell_disabled": self.disabled_cell,
            "missing_sgacls": self.missing_sgacls,
            "notes": self.notes,
            "caveats": self.caveats,
        }


@dataclass
class Verdict:
    action: str  # "permit" | "deny"
    enforced_action: str  # what happens on the wire (monitor => permit)
    src: Sgt
    dst: Sgt
    protocol: str
    port: int | None
    steps: list[Step]
    explanation: str
    caveats: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        last = self.steps[-1] if self.steps else None
        return {
            "flow": f"{self.src.name}({self.src.value}) -> {self.dst.name}({self.dst.value}) "
            f"{self.protocol}{'/' + str(self.port) if self.port is not None else ''}",
            "action": self.action,
            "enforced_action": self.enforced_action,
            "matched_sgacl": last.sgacl.name if last and last.sgacl else None,
            "matched_ace": last.ace.raw if last and last.ace else None,
            "matched_line": last.ace.line_no if last and last.ace else None,
            "decided_by": last.stage if last else None,
            "explanation": self.explanation,
            "caveats": self.caveats,
        }


def _cell_aces(matrix: Matrix, cell: Cell) -> tuple[list[tuple[Sgacl, Ace]], list[str]]:
    acl_by_id = matrix.sgacl_by_id
    out: list[tuple[Sgacl, Ace]] = []
    missing = []
    for sid in cell.sgacl_ids:
        acl = acl_by_id.get(sid)
        if acl is None:
            missing.append(sid)
            continue
        out.extend((acl, ace) for ace in acl.aces)
    return out, missing


def cell_caveats(matrix: Matrix, cell: Cell) -> list[str]:
    """Why an answer that depends on this cell may not match the device exactly (see TS010/TS011/TS013)."""
    out: list[str] = []
    acl_by_id = matrix.sgacl_by_id
    where = "the default policy" if cell is matrix.default_cell else f"cell {matrix.cell_label(cell)}"
    for sid in cell.sgacl_ids:
        acl = acl_by_id.get(sid)
        if acl is None:
            out.append(f"{where} references missing SGACL id '{sid}' (TS013)")
            continue
        for ace in acl.aces:
            if ace.error:
                out.append(f"SGACL '{acl.name}' line {ace.line_no} is unparseable and was excluded from evaluation (TS010)")
            elif ace.warnings or ace.src_qualified:
                out.append(f"SGACL '{acl.name}' line {ace.line_no} is approximated conservatively (TS011)")
    return out


def _catch_all(rule: str) -> str | None:
    return {"PERMIT_IP": "permit", "DENY_IP": "deny"}.get(rule)


def effective_cell(matrix: Matrix, src: Sgt, dst: Sgt) -> Cell | None:
    cell = matrix.cell(src, dst)
    if cell is not None and cell.status == "DISABLED":
        return None
    return cell


def reachability(matrix: Matrix, src: Sgt, dst: Sgt) -> Reach:
    raw_cell = matrix.cell(src, dst)
    cell = effective_cell(matrix, src, dst)
    notes: list[str] = []
    missing: list[str] = []
    permitted = Space.nothing()
    remaining = Space.everything()
    via = "default"
    monitor = False
    caveats: list[str] = []

    if cell is not None and cell is not matrix.default_cell:
        via = "cell"
        monitor = cell.status == "MONITOR"
        caveats += cell_caveats(matrix, cell)
        pairs, missing = _cell_aces(matrix, cell)
        res = evaluate_aces([a for _, a in pairs], remaining)
        permitted, remaining = res.permitted, res.unmatched
        catch = _catch_all(cell.default_rule)
        if catch == "permit":
            permitted, remaining = permitted | remaining, Space.nothing()
        elif catch == "deny":
            remaining = Space.nothing()
        elif not remaining.is_empty():
            via = "cell+default"
            notes.append(f"unmatched traffic ({remaining.describe()}) falls through to the default policy")
    elif raw_cell is not None and raw_cell.status == "DISABLED":
        notes.append("cell exists but is DISABLED; default policy applies")

    if not remaining.is_empty():
        dcell = matrix.default_cell
        if dcell is None:
            notes.append("no default (ANY->ANY) policy found; treating unmatched traffic as denied")
        else:
            caveats += cell_caveats(matrix, dcell)
            pairs, dmissing = _cell_aces(matrix, dcell)
            missing += dmissing
            res = evaluate_aces([a for _, a in pairs], remaining)
            permitted = permitted | res.permitted
            remaining = res.unmatched
            if _catch_all(dcell.default_rule) == "permit":
                permitted = permitted | remaining
            if dcell.status == "MONITOR":
                monitor = True

    enforced = Space.everything() if monitor else permitted
    if monitor:
        notes.append("MONITOR mode: violations are logged, not dropped; all traffic passes on the wire")
    return Reach(
        src,
        dst,
        permitted,
        enforced,
        via,
        monitor,
        disabled_cell=bool(raw_cell and raw_cell.status == "DISABLED"),
        missing_sgacls=missing,
        notes=notes,
        caveats=caveats,
    )


def evaluate_flow(matrix: Matrix, src: Sgt, dst: Sgt, protocol: str, port: int | None = None) -> Verdict:
    protocol = protocol.lower()
    if protocol == "ip":
        raise ValueError("a flow needs a concrete protocol (tcp/udp/icmp); use reachability() for 'all traffic'")
    steps: list[Step] = []
    monitor = False
    caveats: list[str] = []

    def run(stage: str, cell: Cell) -> str | None:
        nonlocal monitor
        if cell.status == "MONITOR":
            monitor = True
        caveats.extend(cell_caveats(matrix, cell))
        pairs, missing = _cell_aces(matrix, cell)
        aces = [a for _, a in pairs]
        hit = first_match(aces, protocol, port)
        if hit is not None:
            acl = next(acl for acl, a in pairs if a is hit)
            steps.append(Step(stage, cell, acl, hit))
            return hit.action
        catch = _catch_all(cell.default_rule)
        note = f"no ACE matched; catch-all {cell.default_rule}"
        if missing:
            note += f"; referenced SGACL id(s) missing: {', '.join(missing)}"
        steps.append(Step(stage, cell, note=note))
        return catch

    cell = effective_cell(matrix, src, dst)
    action = None
    if cell is not None and cell is not matrix.default_cell:
        action = run("cell", cell)
    if action is None:
        dcell = matrix.default_cell
        if dcell is not None:
            action = run("default", dcell)
        if action is None:
            steps.append(Step("default", dcell, note="implicit deny (no catch-all)"))
            action = "deny"

    enforced = "permit" if monitor else action
    last = steps[-1]
    where = "the default policy (ANY->ANY)" if last.stage == "default" else f"cell {matrix.cell_label(last.cell)}"  # type: ignore[arg-type]
    if last.ace is not None:
        expl = (
            f"{action.upper()} by '{last.ace.raw}' (line {last.ace.line_no}) in SGACL '{last.sgacl.name}' "  # type: ignore[union-attr]
            f"of {where}"
        )
    else:
        expl = f"{action.upper()} by {where}: {last.note}"
    if cell is None and matrix.cell(src, dst) is not None:
        expl += " [the specific cell is DISABLED]"
    if monitor and action == "deny":
        expl += ". The cell is in MONITOR mode, so this flow is only logged and actually passes."
    return Verdict(action, enforced, src, dst, protocol, port, steps, expl, caveats)
