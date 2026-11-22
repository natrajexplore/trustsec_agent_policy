"""Zero Trust intent-as-code: declare what must (not) be reachable, verify it against the matrix.

Example intents.yaml:

    intents:
      - id: PCI-01
        description: Guests must never reach PCI systems
        from: [Guests, BYOD]
        to: PCI_Servers
        deny: any
      - id: IOT-02
        description: IoT may only talk HTTPS and NTP to production
        from: IoT_Devices
        to: Production_Servers
        allow_only: [tcp/443, udp/123]
      - id: AD-01
        description: Employees must be able to authenticate
        from: Employees
        to: Domain_Controllers
        must_allow: [tcp/88, udp/88, tcp/389, udp/53]

`from`/`to` accept a name, a list of names, or "*" (every group). Services accept tcp/443, udp/53, a range such as
tcp/8000-8080, a whole protocol (tcp, udp, icmp), a well-known name (ssh) or any/ip (everything). A single service
may be given as a string instead of a list. Checks use the on-the-wire view, so MONITOR cells count as permitting
everything. A result whose verdict depends on unparseable or approximated ACEs carries `caveats`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .acl import Space, parse_service_space
from .analyzers import SEVERITIES
from .evaluator import Reach, reachability
from .models import Matrix, PolicyError, Sgt

MODES = ("deny", "allow_only", "must_allow")
_WILDCARDS = ("*", "any", "all")


@dataclass
class IntentResult:
    id: str
    description: str
    passed: bool
    violations: list[dict[str, Any]] = field(default_factory=list)
    checked_pairs: int = 0
    severity: str = "high"
    caveats: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def _is_wildcard(ref: Any) -> bool:
    return ref is None or (isinstance(ref, str) and ref.strip().lower() in _WILDCARDS)


def _groups(matrix: Matrix, ref: Any) -> list[Sgt]:
    if _is_wildcard(ref):
        return matrix.tag_sgts
    refs = ref if isinstance(ref, list) else [ref]
    if not refs:
        raise ValueError("group list is empty")
    for r in refs:
        if not isinstance(r, str | int) or isinstance(r, bool):
            raise ValueError(f"group reference must be a name or tag value, got {r!r}")
    return [matrix.sgt(r) for r in refs]


def _services(value: Any, mode: str) -> list[str]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items or not all(isinstance(s, str) for s in items):
        raise ValueError(f"'{mode}' must be a service string or a non-empty list of them (e.g. [tcp/443, udp/53])")
    return items


def _space(services: list[str]) -> Space:
    out = Space.nothing()
    for s in services:
        out = out | parse_service_space(s)
    return out


def load_intents(path: str | Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return intents_from_data(data)


def intents_from_data(data: Any) -> list[dict[str, Any]]:
    """Accept {intents: [...]} or a bare list; validate the outer shape."""
    if data is None:
        return []
    intents = data.get("intents", []) if isinstance(data, dict) else data
    if not isinstance(intents, list) or not all(isinstance(i, dict) for i in intents):
        raise ValueError("intents must be a list of mappings (under 'intents:' or at the top level)")
    return intents


def check_intents(
    matrix: Matrix,
    intents: list[dict[str, Any]],
    max_intents: int | None = None,
    max_pairs: int | None = None,
) -> list[IntentResult]:
    """Verify intents. `max_intents` / `max_pairs` (total group pairs checked) bound the work for untrusted callers."""
    if max_intents is not None and len(intents) > max_intents:
        raise ValueError(f"too many intents ({len(intents)}, max {max_intents})")
    results = []
    cache: dict[tuple[str, str], Reach] = {}  # the matrix is not modified during a check
    total_pairs = 0
    for raw in intents:
        if not isinstance(raw, dict):
            raise ValueError("each intent must be a mapping")
        iid = str(raw.get("id") or f"intent-{len(results) + 1}")
        modes = [k for k in MODES if k in raw]
        if len(modes) != 1:
            raise ValueError(f"intent {iid}: specify exactly one of deny / allow_only / must_allow")
        mode = modes[0]
        severity = str(raw.get("severity", "high")).lower()
        if severity not in SEVERITIES:
            raise ValueError(f"intent {iid}: severity must be one of {SEVERITIES}")
        try:
            srcs, dsts = _groups(matrix, raw.get("from")), _groups(matrix, raw.get("to"))
            if mode == "deny" and _is_wildcard(raw["deny"]):
                target = Space.everything()
                services: list[str] = []
            else:
                services = _services(raw[mode], mode)
                target = _space(services)
        except (PolicyError, ValueError) as exc:
            raise ValueError(f"intent {iid}: {str(exc).strip(chr(34) + chr(39))}") from exc
        res = IntentResult(iid, str(raw.get("description", "")), True, severity=severity)
        wildcard = _is_wildcard(raw.get("from")) or _is_wildcard(raw.get("to"))
        caveats: list[str] = []
        for s in srcs:
            for d in dsts:
                if wildcard and s.id == d.id and raw.get("skip_self", True):
                    continue
                res.checked_pairs += 1
                total_pairs += 1
                if max_pairs is not None and total_pairs > max_pairs:
                    raise ValueError(f"intents expand to more than {max_pairs} group pairs; narrow 'from'/'to'")
                wire = cache.get((s.id, d.id))
                if wire is None:
                    wire = cache[(s.id, d.id)] = reachability(matrix, s, d)
                actual = wire.enforced_permitted
                caveats += wire.caveats
                if mode == "deny":
                    bad = actual & target
                    if not bad.is_empty():
                        res.violations.append(
                            {
                                "src": s.name,
                                "dst": d.name,
                                "unexpectedly_permitted": bad.describe(),
                                "decided_by": wire.via,
                                "monitor_mode": wire.monitor,
                            }
                        )
                elif mode == "allow_only":
                    extra = actual - target
                    if not extra.is_empty():
                        res.violations.append(
                            {
                                "src": s.name,
                                "dst": d.name,
                                "permitted_beyond_intent": extra.describe(),
                                "decided_by": wire.via,
                                "monitor_mode": wire.monitor,
                            }
                        )
                else:
                    # exact: every port of every required service must be permitted on the wire
                    missing = [svc for svc in services if not actual.covers(parse_service_space(svc))]
                    if missing:
                        res.violations.append(
                            {"src": s.name, "dst": d.name, "blocked_required_services": missing, "decided_by": wire.via}
                        )
        res.passed = not res.violations
        res.caveats = list(dict.fromkeys(caveats))
        results.append(res)
    return results
