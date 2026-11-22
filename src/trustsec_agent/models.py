"""TrustSec policy model: SGTs, SGACLs and egress matrix cells, with a versioned JSON snapshot format."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from functools import cached_property
from pathlib import Path
from typing import Any

from .acl import Ace, parse_sgacl

SNAPSHOT_SCHEMA = "trustsec-matrix/v1"
ANY_SGT_VALUE = 65535
DEFAULT_RULES = ("NONE", "PERMIT_IP", "DENY_IP")
CELL_STATUSES = ("ENABLED", "DISABLED", "MONITOR")


@dataclass
class Sgt:
    id: str
    name: str
    value: int
    description: str = ""


@dataclass
class Sgacl:
    id: str
    name: str
    content: str
    description: str = ""
    ip_version: str = "IP_AGNOSTIC"

    @cached_property
    def aces(self) -> list[Ace]:
        aces = parse_sgacl(self.content)
        version = (self.ip_version or "IP_AGNOSTIC").upper()
        if version not in ("IP_AGNOSTIC", "AGNOSTIC", ""):
            # An IPV4-only (or IPV6-only) SGACL does not match the other address family, so its denies don't deny
            # that traffic: count them as narrowed. Permits keep over-reporting (they are treated as IP-agnostic).
            for ace in aces:
                if ace.error:
                    continue
                if ace.action == "deny":
                    ace.src_qualified = True
                    ace.warnings.append(f"SGACL is {version}-only; this deny does not apply to the other IP version")
                else:
                    ace.warnings.append(f"SGACL is {version}-only; this permit is treated as IP-agnostic")
        return aces

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "content": self.content,
            "description": self.description,
            "ip_version": self.ip_version,
        }


@dataclass
class Cell:
    id: str
    src_id: str
    dst_id: str
    sgacl_ids: list[str] = field(default_factory=list)
    default_rule: str = "NONE"
    status: str = "ENABLED"
    name: str = ""
    description: str = ""

    def __post_init__(self) -> None:
        self.default_rule = (self.default_rule or "NONE").upper()
        self.status = (self.status or "ENABLED").upper()


class PolicyError(KeyError):
    pass


def _no_duplicates(what: str, values: list[Any]) -> None:
    seen: set[Any] = set()
    dupes: set[str] = set()
    for v in values:
        if v in seen:
            dupes.add(str(v))
        seen.add(v)
    if dupes:
        raise ValueError(f"invalid snapshot: duplicate {what}: {', '.join(sorted(dupes)[:5])}")


@dataclass
class _Index:
    signature: tuple[int, ...]
    sgt_by_id: dict[str, Sgt]
    sgacl_by_id: dict[str, Sgacl]
    cells: dict[tuple[str, str], Cell]
    any_sgt: Sgt | None
    default_cell: Cell | None


@dataclass
class Matrix:
    sgts: list[Sgt]
    sgacls: list[Sgacl]
    cells: list[Cell]
    source: str = "unknown"
    captured_at: str = field(default_factory=lambda: datetime.now(tz=UTC).isoformat(timespec="seconds"))
    _index: _Index | None = field(default=None, init=False, repr=False, compare=False)

    # ---------------------------------------------------------------- indexes
    # Lookups are O(1) through a lazily built index. It is rebuilt automatically when a list is replaced or changes
    # length. Code that replaces an element in place (same length) must call invalidate(); apply_change does.
    def _signature(self) -> tuple[int, ...]:
        return (id(self.sgts), len(self.sgts), id(self.sgacls), len(self.sgacls), id(self.cells), len(self.cells))

    def invalidate(self) -> None:
        self._index = None

    def _idx(self) -> _Index:
        sig = self._signature()
        idx = self._index
        if idx is None or idx.signature != sig:
            any_sgt = next((s for s in self.sgts if s.value == ANY_SGT_VALUE or s.name.upper() == "ANY"), None)
            cells: dict[tuple[str, str], Cell] = {}
            for c in self.cells:
                cells.setdefault((c.src_id, c.dst_id), c)  # first wins, as before; from_dict rejects duplicates
            idx = _Index(
                sig,
                {s.id: s for s in self.sgts},
                {a.id: a for a in self.sgacls},
                cells,
                any_sgt,
                cells.get((any_sgt.id, any_sgt.id)) if any_sgt else None,
            )
            self._index = idx
        return idx

    @property
    def sgt_by_id(self) -> dict[str, Sgt]:
        return self._idx().sgt_by_id

    @property
    def sgacl_by_id(self) -> dict[str, Sgacl]:
        return self._idx().sgacl_by_id

    @property
    def any_sgt(self) -> Sgt | None:
        return self._idx().any_sgt

    @property
    def default_cell(self) -> Cell | None:
        return self._idx().default_cell

    @property
    def tag_sgts(self) -> list[Sgt]:
        """Real security groups (excludes the ANY pseudo-group)."""
        any_sgt = self.any_sgt
        return sorted((s for s in self.sgts if s is not any_sgt), key=lambda s: s.value)

    def sgt(self, ref: str | int) -> Sgt:
        """Look up an SGT by name (case-insensitive), numeric tag value, or id."""
        text = str(ref).strip()
        for s in self.sgts:
            if s.name.lower() == text.lower() or s.id == text:
                return s
        value: int | None = None
        if text.isascii() and text.isdigit():
            value = int(text)
        elif text.lower().startswith("0x"):
            try:
                value = int(text, 16)
            except ValueError:
                value = None
        if value is not None:
            for s in self.sgts:
                if s.value == value:
                    return s
        raise PolicyError(f"unknown SGT '{ref}' (known: {', '.join(s.name for s in self.tag_sgts)})")

    def sgacl(self, ref: str) -> Sgacl:
        for a in self.sgacls:
            if a.name.lower() == ref.lower() or a.id == ref:
                return a
        raise PolicyError(f"unknown SGACL '{ref}'")

    def cell(self, src: Sgt, dst: Sgt) -> Cell | None:
        return self._idx().cells.get((src.id, dst.id))

    def cell_label(self, cell: Cell) -> str:
        by_id = self.sgt_by_id
        s, d = by_id.get(cell.src_id), by_id.get(cell.dst_id)
        return f"{s.name if s else cell.src_id} -> {d.name if d else cell.dst_id}"

    # ---------------------------------------------------------------- serialization
    def to_dict(self) -> dict[str, Any]:
        by_id = self.sgt_by_id
        acl_by_id = self.sgacl_by_id
        cells = []
        for c in sorted(
            self.cells,
            key=lambda c: (
                by_id[c.src_id].value if c.src_id in by_id else -1,
                by_id[c.dst_id].value if c.dst_id in by_id else -1,
            ),
        ):
            d = asdict(c)
            d["src"] = by_id[c.src_id].name if c.src_id in by_id else None
            d["dst"] = by_id[c.dst_id].name if c.dst_id in by_id else None
            d["sgacls"] = [acl_by_id[i].name if i in acl_by_id else None for i in c.sgacl_ids]
            cells.append(d)
        return {
            "schema": SNAPSHOT_SCHEMA,
            "source": self.source,
            "captured_at": self.captured_at,
            "sgts": [asdict(s) for s in sorted(self.sgts, key=lambda s: s.value)],
            "sgacls": [a.to_dict() for a in sorted(self.sgacls, key=lambda a: a.name.lower())],
            "cells": cells,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Matrix:
        """Build a Matrix from a `trustsec-matrix/v1` snapshot. Invalid or ambiguous snapshots raise ValueError.

        Ambiguity is rejected rather than guessed (duplicate cells for one pair, unknown status values), because a
        silently mis-read snapshot would produce confident but wrong answers.
        """
        if not isinstance(data, dict):
            raise ValueError("snapshot must be a JSON object")
        if data.get("schema") != SNAPSHOT_SCHEMA:
            raise ValueError(f"unsupported snapshot schema {data.get('schema')!r}, expected {SNAPSHOT_SCHEMA}")
        for key in ("sgts", "sgacls", "cells"):
            if not isinstance(data.get(key), list):
                raise ValueError(f"snapshot field '{key}' must be a list")
        try:
            sgts = [
                Sgt(id=str(s["id"]), name=str(s["name"]), value=int(s["value"]), description=s.get("description", ""))
                for s in data["sgts"]
            ]
            sgacls = [
                Sgacl(
                    id=str(a["id"]),
                    name=str(a["name"]),
                    content=str(a.get("content", "")),
                    description=a.get("description", ""),
                    ip_version=a.get("ip_version", "IP_AGNOSTIC"),
                )
                for a in data["sgacls"]
            ]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"invalid snapshot: SGT/SGACL entry is missing or has a bad field ({exc})") from exc
        _no_duplicates("SGT id", [s.id for s in sgts])
        _no_duplicates("SGT name", [s.name.lower() for s in sgts])  # lookups are case-insensitive
        _no_duplicates("SGT value", [s.value for s in sgts])
        _no_duplicates("SGACL id", [a.id for a in sgacls])
        _no_duplicates("SGACL name", [a.name.lower() for a in sgacls])
        name_to_sgt = {s.name: s.id for s in sgts}
        sgt_ids = {s.id for s in sgts}
        name_to_acl = {a.name: a.id for a in sgacls}
        cells = []
        for n, c in enumerate(data["cells"], 1):
            if not isinstance(c, dict):
                raise ValueError(f"cell #{n} must be an object")
            src_id = c.get("src_id") or name_to_sgt.get(c.get("src"))  # type: ignore[arg-type]
            dst_id = c.get("dst_id") or name_to_sgt.get(c.get("dst"))  # type: ignore[arg-type]
            if src_id not in sgt_ids or dst_id not in sgt_ids:
                raise ValueError(f"cell #{n} ({c.get('src')} -> {c.get('dst')}) references an unknown SGT")
            ids = c.get("sgacl_ids")
            if ids is None:
                ids = [name_to_acl.get(a, a) for a in c.get("sgacls", [])]
            if not isinstance(ids, list):
                raise ValueError(f"cell #{n}: sgacl_ids must be a list")
            rule = str(c.get("default_rule") or "NONE").upper()
            status = str(c.get("status") or "ENABLED").upper()
            if rule not in DEFAULT_RULES:
                raise ValueError(f"cell #{n}: default_rule {rule!r} is not one of {DEFAULT_RULES}")
            if status not in CELL_STATUSES:
                raise ValueError(f"cell #{n}: status {status!r} is not one of {CELL_STATUSES}")
            cells.append(
                Cell(
                    id=str(c.get("id") or f"{src_id}:{dst_id}"),
                    src_id=src_id,
                    dst_id=dst_id,
                    sgacl_ids=[str(i) for i in ids],
                    default_rule=rule,
                    status=status,
                    name=c.get("name", ""),
                    description=c.get("description", ""),
                )
            )
        _no_duplicates("cell for SGT pair", [(c.src_id, c.dst_id) for c in cells])
        return cls(
            sgts,
            sgacls,
            cells,
            source=str(data.get("source", "snapshot")),
            captured_at=str(data.get("captured_at", datetime.now(tz=UTC).isoformat(timespec="seconds"))),
        )

    @property
    def version(self) -> str:
        """Content hash of the policy (SGTs, SGACL content, cells), ignoring capture metadata.

        A preview (simulate_change) reports it; a write passes it back as `expected_version` and is refused if the
        live policy no longer matches, so what a human approved is exactly what gets applied.
        """
        data = self.to_dict()
        data.pop("source", None)
        data.pop("captured_at", None)
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8", newline="\n")

    @classmethod
    def load(cls, path: str | Path) -> Matrix:
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def copy(self) -> Matrix:
        return Matrix.from_dict(self.to_dict())
