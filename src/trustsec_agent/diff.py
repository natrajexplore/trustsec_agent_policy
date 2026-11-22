"""Effective-access diff between two matrices, and what-if simulation of proposed changes.

A config diff says "line 3 of SGACL Web_Only changed". An effective-access
diff says "Contractors can now reach PCI_Servers on tcp/1433". Reviewers and
auditors care about the second, so every diff here is computed on reachability.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from typing import Any

from .acl import Space, is_valid_name
from .analyzers import analyze
from .evaluator import reachability
from .models import CELL_STATUSES, DEFAULT_RULES, Cell, Matrix, PolicyError, Sgacl


@dataclass
class AccessDelta:
    src: str
    dst: str
    newly_permitted: Space
    newly_denied: Space
    before: str
    after: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "newly_permitted": self.newly_permitted.describe(),
            "newly_denied": self.newly_denied.describe(),
            "before": self.before,
            "after": self.after,
        }


@dataclass
class MatrixDiff:
    sgts_added: list[str] = field(default_factory=list)
    sgts_removed: list[str] = field(default_factory=list)
    sgacls_added: list[str] = field(default_factory=list)
    sgacls_removed: list[str] = field(default_factory=list)
    sgacls_changed: dict[str, list[str]] = field(default_factory=dict)
    cells_added: list[str] = field(default_factory=list)
    cells_removed: list[str] = field(default_factory=list)
    cells_changed: dict[str, dict[str, Any]] = field(default_factory=dict)
    access: list[AccessDelta] = field(default_factory=list)
    findings_new: list[dict[str, Any]] = field(default_factory=list)
    findings_resolved: list[dict[str, Any]] = field(default_factory=list)
    score_before: int = 0
    score_after: int = 0

    @property
    def has_changes(self) -> bool:
        return any(
            [
                self.sgts_added,
                self.sgts_removed,
                self.sgacls_added,
                self.sgacls_removed,
                self.sgacls_changed,
                self.cells_added,
                self.cells_removed,
                self.cells_changed,
                self.access,
            ]
        )

    @property
    def exposure_increased(self) -> bool:
        return any(not d.newly_permitted.is_empty() for d in self.access)

    def to_dict(self) -> dict[str, Any]:
        return {
            "has_changes": self.has_changes,
            "exposure_increased": self.exposure_increased,
            "posture_score": {"before": self.score_before, "after": self.score_after},
            "sgts": {"added": self.sgts_added, "removed": self.sgts_removed},
            "sgacls": {"added": self.sgacls_added, "removed": self.sgacls_removed, "changed": self.sgacls_changed},
            "cells": {"added": self.cells_added, "removed": self.cells_removed, "changed": self.cells_changed},
            "effective_access_changes": [d.to_dict() for d in self.access],
            "findings_new": self.findings_new,
            "findings_resolved": self.findings_resolved,
        }


def _cell_view(m: Matrix) -> dict[str, dict[str, Any]]:
    acl = m.sgacl_by_id
    out = {}
    for c in m.cells:
        out[m.cell_label(c)] = {
            "sgacls": [acl[i].name if i in acl else f"<missing {i}>" for i in c.sgacl_ids],
            "default_rule": c.default_rule,
            "status": c.status,
        }
    return out


def _fkey(f: dict[str, Any]) -> tuple[str, str, str]:
    return (f["rule_id"], f["location"], f["detail"])


def diff(before: Matrix, after: Matrix) -> MatrixDiff:
    d = MatrixDiff()
    b_sgt, a_sgt = {s.name for s in before.tag_sgts}, {s.name for s in after.tag_sgts}
    d.sgts_added, d.sgts_removed = sorted(a_sgt - b_sgt), sorted(b_sgt - a_sgt)
    b_acl, a_acl = {a.name: a for a in before.sgacls}, {a.name: a for a in after.sgacls}
    d.sgacls_added, d.sgacls_removed = sorted(set(a_acl) - set(b_acl)), sorted(set(b_acl) - set(a_acl))
    for name in sorted(set(a_acl) & set(b_acl)):
        old, new = b_acl[name].content.strip().splitlines(), a_acl[name].content.strip().splitlines()
        if old != new:
            d.sgacls_changed[name] = list(difflib.unified_diff(old, new, "before", "after", lineterm="", n=0))[2:]
    bc, ac = _cell_view(before), _cell_view(after)
    d.cells_added, d.cells_removed = sorted(set(ac) - set(bc)), sorted(set(bc) - set(ac))
    for k in sorted(set(ac) & set(bc)):
        if ac[k] != bc[k]:
            d.cells_changed[k] = {f: {"before": bc[k][f], "after": ac[k][f]} for f in ac[k] if ac[k][f] != bc[k][f]}

    # Every pair that exists on either side. A group that does not exist on one side reaches nothing there, so a newly
    # added group's access shows up as newly permitted (and trips --fail-on-exposure) instead of being skipped.
    b_by = {s.name: s for s in before.tag_sgts}
    a_by = {s.name: s for s in after.tag_sgts}

    def wire(m: Matrix, by: dict[str, Any], s: str, t: str) -> Space:
        if s not in by or t not in by:
            return Space.nothing()
        return reachability(m, by[s], by[t]).enforced_permitted

    names = sorted(b_sgt | a_sgt)
    for s_name in names:
        for t_name in names:
            rb = wire(before, b_by, s_name, t_name)
            ra = wire(after, a_by, s_name, t_name)
            if ra != rb:
                d.access.append(AccessDelta(s_name, t_name, ra - rb, rb - ra, rb.describe(), ra.describe()))

    fa, fb = analyze(after), analyze(before)
    d.score_before, d.score_after = fb.score, fa.score
    after_f = {_fkey(f.to_dict()): f.to_dict() for f in fa.findings}
    before_f = {_fkey(f.to_dict()): f.to_dict() for f in fb.findings}
    d.findings_new = [after_f[k] for k in after_f if k not in before_f]
    d.findings_resolved = [before_f[k] for k in before_f if k not in after_f]
    return d


# ----------------------------------------------------------------------------- simulation


def apply_change(matrix: Matrix, change: dict[str, Any]) -> Matrix:
    """Return a copy of the matrix with one proposed change applied.

    change types:
      {"type": "set_cell", "src": "Employees", "dst": "PCI_Servers",
       "sgacls": ["PCI_Allowed"], "default_rule": "DENY_IP", "status": "ENABLED"}
      {"type": "delete_cell", "src": ..., "dst": ...}
      {"type": "set_sgacl", "name": "Web_Only", "content": "permit tcp dst eq 443\\ndeny ip log"}
      {"type": "set_default", "default_rule": "DENY_IP", "sgacls": [], "status": "ENABLED"}
    """
    if not isinstance(change, dict):
        raise ValueError(f"each change must be a mapping with a 'type', got {change!r:.80}")
    m = matrix.copy()
    try:
        return _apply(m, change)
    except KeyError as exc:
        if isinstance(exc, PolicyError):
            raise
        raise ValueError(f"change {change.get('type')!r} is missing field {exc}") from exc
    finally:
        m.invalidate()


def _names(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"'{what}' must be a list of SGACL names")
    return value


def _apply(m: Matrix, change: dict[str, Any]) -> Matrix:
    kind = change.get("type")
    if kind in ("set_cell", "delete_cell"):
        src, dst = m.sgt(change["src"]), m.sgt(change["dst"])
        any_sgt = m.any_sgt
        if any_sgt is not None and (src is any_sgt) != (dst is any_sgt):
            raise ValueError("ANY can only be used as ANY -> ANY (the default policy); use set_default for it")
        existing = m.cell(src, dst)
        if kind == "delete_cell":
            if existing is None:
                raise PolicyError(f"no cell {src.name} -> {dst.name}")
            m.cells.remove(existing)
            return m
        rule = str(change.get("default_rule", existing.default_rule if existing else "NONE")).upper()
        status = str(change.get("status", existing.status if existing else "ENABLED")).upper()
        if rule not in DEFAULT_RULES or status not in CELL_STATUSES:
            raise ValueError(f"default_rule must be one of {DEFAULT_RULES}, status one of {CELL_STATUSES}")
        if "sgacls" in change:
            ids = [m.sgacl(n).id for n in _names(change["sgacls"], "sgacls")]
        else:
            ids = existing.sgacl_ids if existing else []
        if existing:
            existing.sgacl_ids, existing.default_rule, existing.status = ids, rule, status
        else:
            m.cells.append(
                Cell(
                    id=f"proposed:{src.id}:{dst.id}",
                    src_id=src.id,
                    dst_id=dst.id,
                    sgacl_ids=ids,
                    default_rule=rule,
                    status=status,
                    name=f"{src.name}-{dst.name}",
                )
            )
        return m
    if kind == "set_sgacl":
        name = str(change["name"])
        content = change["content"]
        if not isinstance(content, str):
            raise ValueError("'content' must be a string of ACE lines")
        if not is_valid_name(name):
            raise ValueError("SGACL names may contain only letters, digits and underscore")
        try:
            acl = m.sgacl(name)
            m.sgacls[m.sgacls.index(acl)] = Sgacl(acl.id, acl.name, content, acl.description, acl.ip_version)
        except PolicyError:
            m.sgacls.append(Sgacl(f"proposed:{name}", name, content))
        return m
    if kind == "set_default":
        dcell = m.default_cell
        if dcell is None:
            raise PolicyError("matrix has no default cell")
        rule = str(change.get("default_rule", dcell.default_rule)).upper()
        status = str(change.get("status", dcell.status)).upper()
        if rule not in DEFAULT_RULES or status not in CELL_STATUSES:
            raise ValueError(f"default_rule must be one of {DEFAULT_RULES}, status one of {CELL_STATUSES}")
        dcell.default_rule, dcell.status = rule, status
        if "sgacls" in change:
            dcell.sgacl_ids = [m.sgacl(n).id for n in _names(change["sgacls"], "sgacls")]
        return m
    raise ValueError(f"unknown change type {kind!r} (set_cell, delete_cell, set_sgacl, set_default)")


def simulate(matrix: Matrix, changes: list[dict[str, Any]]) -> tuple[Matrix, MatrixDiff]:
    if not isinstance(changes, list):
        raise ValueError("changes must be a list of change mappings")
    proposed = matrix
    for ch in changes:
        proposed = apply_change(proposed, ch)
    return proposed, diff(matrix, proposed)
