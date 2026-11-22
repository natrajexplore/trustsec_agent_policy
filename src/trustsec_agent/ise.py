"""Cisco ISE ERS client for TrustSec objects, plus the file backend used for policy-as-code and labs.

ERS resources used (ISE 2.4+ / 3.x):
  GET  /ers/config/sgt[/{id}]
  GET  /ers/config/sgacl[/{id}]            PUT /ers/config/sgacl/{id}
  GET  /ers/config/egressmatrixcell[/{id}] PUT /ers/config/egressmatrixcell/{id}  POST /ers/config/egressmatrixcell

Requires an ISE admin with ERS read (and ERS write for changes) and ERS enabled
under Administration > Settings > API Settings.
"""

from __future__ import annotations

import asyncio
import email.utils
import json
import logging
import os
import posixpath
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import httpx2

from .acl import is_valid_name, parse_sgacl
from .models import CELL_STATUSES, DEFAULT_RULES, Cell, Matrix, PolicyError, Sgacl, Sgt

log = logging.getLogger("trustsec.ise")
_RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRY_AFTER = 30.0  # seconds; a server can't stall the client indefinitely
MAX_PAGES = 1000  # 100k objects per resource at size=100


class IseError(RuntimeError):
    pass


def validate_sgacl_content(name: str, content: str) -> None:
    """Refuse SGACL writes that devices would reject or the engine could not evaluate (defense in depth)."""
    if not is_valid_name(name):
        raise ValueError("SGACL names may contain only letters, digits and underscore")
    bad = [f"line {a.line_no}: {a.error}" for a in parse_sgacl(content) if a.error]
    if bad:
        raise ValueError("refusing invalid SGACL: " + "; ".join(bad))


def _retry_after(value: str | None, default: float) -> float:
    """Retry-After is delta-seconds or an HTTP-date. Anything unparseable falls back; the result is capped."""
    if not value:
        return min(default, MAX_RETRY_AFTER)
    try:
        delay = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
            delay = when.timestamp() - time.time()
        except (TypeError, ValueError, IndexError, OverflowError):
            delay = default
    if delay != delay:  # NaN
        delay = default
    return max(0.0, min(delay, MAX_RETRY_AFTER))


@dataclass
class IseSettings:
    host: str
    username: str
    password: str = field(repr=False)  # never appear in logs, tracebacks or error reprs
    verify: bool | str = True
    port: int | None = None
    timeout: float = 30.0
    concurrency: int = 8
    csrf: bool = False

    def __post_init__(self) -> None:
        if self.host.lower().startswith("http://"):
            raise IseError("refusing http:// for ISE: ERS uses HTTP Basic auth, which would send credentials in cleartext")
        raw = self.host.strip().rstrip("/")
        u = urlsplit(raw if "://" in raw else f"https://{raw}")
        if u.scheme.lower() != "https" or not u.hostname:
            raise IseError("ISE_HOST must be a host name or https://host[:port]")
        if u.username or u.password or "@" in u.netloc:
            raise IseError("ISE_HOST must not contain credentials; use ISE_USERNAME / ISE_PASSWORD")
        if u.path or u.query or u.fragment:
            raise IseError("ISE_HOST must not contain a path, query or fragment")
        self.host = u.netloc  # host[:port] only: this is what appears in snapshots, reports and tool results
        if self.port is not None and not 0 < self.port < 65536:
            raise IseError(f"ISE_ERS_PORT {self.port} is out of range")
        if self.verify is False:
            log.warning("TLS certificate verification for ISE is DISABLED (ISE_VERIFY_TLS=false); use ISE_CA_BUNDLE instead")

    @classmethod
    def from_env(cls) -> IseSettings:
        missing = [v for v in ("ISE_HOST", "ISE_USERNAME", "ISE_PASSWORD") if not os.environ.get(v)]
        if missing:
            raise IseError(f"set {', '.join(missing)} to talk to ISE (or use a snapshot file)")
        verify: bool | str = os.environ.get("ISE_CA_BUNDLE") or os.environ.get("ISE_VERIFY_TLS", "true").lower() != "false"
        port = os.environ.get("ISE_ERS_PORT")
        if port and not port.isdigit():
            raise IseError("ISE_ERS_PORT must be a number")
        return cls(
            os.environ["ISE_HOST"],
            os.environ["ISE_USERNAME"],
            os.environ["ISE_PASSWORD"],
            verify=verify,
            port=int(port) if port else None,
            csrf=os.environ.get("ISE_CSRF", "false").lower() == "true",
        )

    @property
    def base_url(self) -> str:
        host = f"https://{self.host}"
        return f"{host}:{self.port}" if self.port else host

    @property
    def origin(self) -> tuple[str, str, int]:
        u = urlsplit(self.base_url)
        return (u.scheme.lower(), (u.hostname or "").lower(), u.port or 443)


class IseClient:
    def __init__(self, settings: IseSettings, transport: httpx2.AsyncBaseTransport | None = None) -> None:
        self.s = settings
        self._client = httpx2.AsyncClient(
            base_url=settings.base_url,
            auth=httpx2.BasicAuth(settings.username, settings.password),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            verify=settings.verify,
            timeout=settings.timeout,
            transport=transport,
        )
        self._sem = asyncio.Semaphore(settings.concurrency)
        self._csrf_token: str | None = None

    async def __aenter__(self) -> IseClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._client.aclose()

    async def _request(self, method: str, url: str, **kw: Any) -> httpx2.Response:
        if self.s.csrf and method != "GET":
            kw.setdefault("headers", {})["X-CSRF-Token"] = await self._csrf()
        delay = 1.0
        for attempt in range(4):
            async with self._sem:
                try:
                    r = await self._client.request(method, url, **kw)
                except httpx2.TransportError as exc:
                    # a POST may already have been applied: only retry it when the connection never opened
                    if attempt == 3 or (method == "POST" and not isinstance(exc, httpx2.ConnectError)):
                        raise IseError(f"cannot reach ISE at {self.s.base_url}: {exc}") from exc
                    await asyncio.sleep(delay)
                    delay *= 2
                    continue
            if r.status_code in _RETRY_STATUS and attempt < 3 and (method != "POST" or r.status_code in (429, 503)):
                await asyncio.sleep(_retry_after(r.headers.get("Retry-After"), delay))
                delay *= 2
                continue
            if r.status_code == 401:
                raise IseError("ISE rejected the credentials (401). Check ERS admin user/password.")
            if r.status_code == 403:
                raise IseError("ISE refused the request (403). The user needs the ERS Admin/Operator role.")
            if r.status_code >= 400:
                raise IseError(f"ISE {method} {url} failed: HTTP {r.status_code} {r.text[:300]}")
            return r
        raise IseError(f"ISE {method} {url} kept failing")

    async def _csrf(self) -> str:
        if self._csrf_token is None:
            r = await self._request("GET", "/ers/config/sgt", params={"size": 1}, headers={"X-CSRF-Token": "fetch"})
            token = r.headers.get("X-CSRF-Token", "")
            if not token:
                raise IseError("ISE_CSRF=true but ISE returned no X-CSRF-Token; disable ISE_CSRF or enable CSRF in ERS settings")
            self._csrf_token = token
        return self._csrf_token

    def _same_origin_path(self, href: str) -> str:
        """Turn a nextPage href into a path on *our* ISE. Any other origin is refused: following it would send the
        Basic-auth credentials to a host the operator never configured."""
        u = urlsplit(href)
        if u.scheme or u.netloc:
            origin = (u.scheme.lower(), (u.hostname or "").lower(), u.port or 443)
            if origin != self.s.origin:
                raise IseError(f"refusing to follow ERS pagination link to another origin ({u.scheme}://{u.netloc})")
        if ".." in u.path.split("/") or posixpath.normpath(u.path) != u.path or not u.path.startswith("/ers/config/"):
            raise IseError("refusing ERS pagination link outside /ers/config/")
        return u.path + (f"?{u.query}" if u.query else "")

    def _json(self, r: httpx2.Response) -> dict[str, Any]:
        try:
            data = r.json()
        except ValueError as exc:
            raise IseError(f"ISE returned a non-JSON response for {r.request.url.path}") from exc
        if not isinstance(data, dict):
            raise IseError(f"ISE returned an unexpected JSON document for {r.request.url.path}")
        return data

    async def list_ids(self, resource: str) -> list[str]:
        ids: list[str] = []
        url: str | None = f"/ers/config/{resource}"
        params: dict[str, Any] | None = {"size": 100, "page": 1}
        seen: set[str] = set()
        while url:
            if url in seen or len(seen) >= MAX_PAGES:
                raise IseError(f"ERS pagination for '{resource}' does not terminate (repeated or > {MAX_PAGES} pages)")
            seen.add(url if params is None else f"{url}?page={params['page']}")
            r = await self._request("GET", url, params=params)
            sr = self._json(r).get("SearchResult") or {}
            ids += [str(res["id"]) for res in sr.get("resources", []) if isinstance(res, dict) and "id" in res]
            nxt = (sr.get("nextPage") or {}).get("href")
            url, params = (self._same_origin_path(nxt), None) if nxt else (None, None)
        return ids

    async def get(self, resource: str, wrapper: str, obj_id: str) -> dict[str, Any]:
        r = await self._request("GET", f"/ers/config/{resource}/{quote(obj_id, safe='')}")
        data = self._json(r).get(wrapper)
        if not isinstance(data, dict):
            raise IseError(f"ISE response for {resource}/{obj_id} has no '{wrapper}' object")
        return data

    async def get_all(self, resource: str, wrapper: str) -> list[dict[str, Any]]:
        ids = await self.list_ids(resource)
        return list(await asyncio.gather(*(self.get(resource, wrapper, i) for i in ids)))

    async def fetch_matrix(self) -> Matrix:
        sgts_raw, acls_raw, cells_raw = await asyncio.gather(
            self.get_all("sgt", "Sgt"), self.get_all("sgacl", "Sgacl"), self.get_all("egressmatrixcell", "EgressMatrixCell")
        )
        try:
            return self._to_matrix(sgts_raw, acls_raw, cells_raw)
        except (KeyError, TypeError, ValueError) as exc:
            raise IseError(f"unexpected ERS object format from ISE: {exc!r}") from exc

    def _to_matrix(self, sgts_raw: list[dict[str, Any]], acls_raw: list[dict[str, Any]], cells_raw: list[Any]) -> Matrix:
        sgts = [
            Sgt(id=s["id"], name=s["name"], value=int(s.get("value", -1)), description=s.get("description", "")) for s in sgts_raw
        ]
        acls = [
            Sgacl(
                id=a["id"],
                name=a["name"],
                content=a.get("aclcontent", ""),
                description=a.get("description", ""),
                ip_version=a.get("ipVersion", "IP_AGNOSTIC"),
            )
            for a in acls_raw
        ]
        cells = [
            Cell(
                id=c["id"],
                src_id=c["sourceSgtId"],
                dst_id=c["destinationSgtId"],
                sgacl_ids=list(c.get("sgacls") or []),
                default_rule=c.get("defaultRule", "NONE"),
                status=c.get("matrixCellStatus", "ENABLED"),
                name=c.get("name", ""),
                description=c.get("description", ""),
            )
            for c in cells_raw
        ]
        return Matrix(sgts, acls, cells, source=f"ise:{self.s.host}")

    async def put_cell(self, cell: Cell) -> None:
        body = {
            "EgressMatrixCell": {
                "id": cell.id,
                "name": cell.name,
                "description": cell.description,
                "sourceSgtId": cell.src_id,
                "destinationSgtId": cell.dst_id,
                "matrixCellStatus": cell.status,
                "defaultRule": cell.default_rule,
                "sgacls": cell.sgacl_ids,
            }
        }
        await self._request("PUT", f"/ers/config/egressmatrixcell/{quote(cell.id, safe='')}", content=json.dumps(body))

    async def create_cell(self, cell: Cell) -> str:
        body = {
            "EgressMatrixCell": {
                "name": cell.name,
                "description": cell.description,
                "sourceSgtId": cell.src_id,
                "destinationSgtId": cell.dst_id,
                "matrixCellStatus": cell.status,
                "defaultRule": cell.default_rule,
                "sgacls": cell.sgacl_ids,
            }
        }
        r = await self._request("POST", "/ers/config/egressmatrixcell", content=json.dumps(body))
        return r.headers.get("Location", "").rstrip("/").rsplit("/", 1)[-1]

    async def put_sgacl(self, acl: Sgacl) -> None:
        body = {
            "Sgacl": {
                "id": acl.id,
                "name": acl.name,
                "description": acl.description,
                "aclcontent": acl.content,
                "ipVersion": acl.ip_version,
            }
        }
        await self._request("PUT", f"/ers/config/sgacl/{quote(acl.id, safe='')}", content=json.dumps(body))


# ----------------------------------------------------------------------------- backends


class Backend(Protocol):
    name: str

    async def load(self) -> Matrix: ...
    async def set_cell(
        self, src: str, dst: str, sgacls: list[str], default_rule: str, status: str, expected_version: str | None = None
    ) -> dict[str, Any]: ...
    async def set_sgacl(self, name: str, content: str, expected_version: str | None = None) -> dict[str, Any]: ...


def _validate_cell(default_rule: str, status: str) -> tuple[str, str]:
    rule, st = default_rule.upper(), status.upper()
    if rule not in DEFAULT_RULES:
        raise ValueError(f"default_rule must be one of {DEFAULT_RULES}")
    if st not in CELL_STATUSES:
        raise ValueError(f"status must be one of {CELL_STATUSES}")
    return rule, st


MAX_CELL_SGACLS = 64


class StalePolicyError(IseError):
    """The policy changed between the preview a human approved and the write."""


def check_version(m: Matrix, expected_version: str | None) -> None:
    """Optimistic concurrency: refuse to write if the live policy differs from the previewed one."""
    if expected_version is not None and m.version != expected_version:
        raise StalePolicyError(
            "the TrustSec policy changed since the change was previewed; nothing was written. "
            "Re-run simulate_change, review the new diff and approve again."
        )


def _validate_sgacl_names(sgacls: list[str]) -> None:
    if not isinstance(sgacls, list) or not all(isinstance(n, str) for n in sgacls):
        raise ValueError("sgacls must be a list of SGACL names")
    if len(sgacls) > MAX_CELL_SGACLS:
        raise ValueError(f"a cell can reference at most {MAX_CELL_SGACLS} SGACLs")


class FileBackend:
    """Policy-as-code: the matrix lives in a JSON snapshot (e.g. in Git). Writes are atomic."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.name = f"file:{self.path.name}"

    async def load(self) -> Matrix:
        return Matrix.load(self.path)

    def _save(self, m: Matrix) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".tsagent-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(m.to_dict(), fh, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    async def set_cell(
        self, src: str, dst: str, sgacls: list[str], default_rule: str, status: str, expected_version: str | None = None
    ) -> dict[str, Any]:
        rule, st = _validate_cell(default_rule, status)
        _validate_sgacl_names(sgacls)
        from .diff import apply_change

        m = await self.load()
        check_version(m, expected_version)
        new = apply_change(m, {"type": "set_cell", "src": src, "dst": dst, "sgacls": sgacls, "default_rule": rule, "status": st})
        self._save(new)
        return {"backend": self.name, "cell": f"{new.sgt(src).name} -> {new.sgt(dst).name}", "updated": True}

    async def set_sgacl(self, name: str, content: str, expected_version: str | None = None) -> dict[str, Any]:
        from .diff import apply_change

        validate_sgacl_content(name, content)
        m = await self.load()
        m.sgacl(name)  # must exist: same contract as ISE (create SGACLs deliberately, not as a side effect)
        check_version(m, expected_version)
        self._save(apply_change(m, {"type": "set_sgacl", "name": name, "content": content}))
        return {"backend": self.name, "sgacl": name, "updated": True}


class IseBackend:
    def __init__(self, settings: IseSettings, transport: httpx2.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self.transport = transport
        self.name = f"ise:{settings.host}"

    def client(self) -> IseClient:
        return IseClient(self.settings, self.transport)

    async def load(self) -> Matrix:
        async with self.client() as c:
            return await c.fetch_matrix()

    async def set_cell(
        self, src: str, dst: str, sgacls: list[str], default_rule: str, status: str, expected_version: str | None = None
    ) -> dict[str, Any]:
        rule, st = _validate_cell(default_rule, status)
        _validate_sgacl_names(sgacls)
        async with self.client() as c:
            m = await c.fetch_matrix()
            s, d = m.sgt(src), m.sgt(dst)
            if m.any_sgt is not None and (s is m.any_sgt) != (d is m.any_sgt):
                raise ValueError("ANY can only be used as ANY -> ANY (the default policy)")
            check_version(m, expected_version)
            ids = [m.sgacl(n).id for n in sgacls]
            cell = m.cell(s, d)
            if cell is None:
                new = Cell(
                    id="",
                    src_id=s.id,
                    dst_id=d.id,
                    sgacl_ids=ids,
                    default_rule=rule,
                    status=st,
                    name=f"{s.name}-{d.name}",
                    description="created by trustsec-policy-agent",
                )
                new_id = await c.create_cell(new)
                return {"backend": self.name, "cell": f"{s.name} -> {d.name}", "created": True, "id": new_id}
            # ERS has no conditional PUT: re-read the one object right before writing to narrow the race window
            # (best effort, not atomic).
            fresh = await c.get("egressmatrixcell", "EgressMatrixCell", cell.id)
            seen = (
                list(fresh.get("sgacls") or []),
                str(fresh.get("defaultRule", "")).upper(),
                str(fresh.get("matrixCellStatus", "")).upper(),
            )
            if expected_version is not None and seen != (cell.sgacl_ids, cell.default_rule, cell.status):
                raise StalePolicyError(f"cell {s.name} -> {d.name} changed on ISE during the write; nothing was written")
            cell.sgacl_ids, cell.default_rule, cell.status = ids, rule, st
            await c.put_cell(cell)
            return {"backend": self.name, "cell": f"{s.name} -> {d.name}", "updated": True, "id": cell.id}

    async def set_sgacl(self, name: str, content: str, expected_version: str | None = None) -> dict[str, Any]:
        validate_sgacl_content(name, content)
        async with self.client() as c:
            m = await c.fetch_matrix()
            try:
                acl = m.sgacl(name)
            except PolicyError as exc:
                raise IseError(f"SGACL {name} does not exist on ISE; create it in ISE first") from exc
            check_version(m, expected_version)
            fresh = await c.get("sgacl", "Sgacl", acl.id)  # best-effort re-read right before the PUT
            if expected_version is not None and fresh.get("aclcontent", "") != acl.content:
                raise StalePolicyError(f"SGACL {name} changed on ISE during the write; nothing was written")
            acl.content = content
            await c.put_sgacl(acl)
            return {"backend": self.name, "sgacl": name, "updated": True, "id": acl.id}


def backend_from_env(snapshot: str | None = None) -> Backend:
    path = snapshot or os.environ.get("TSA_SNAPSHOT")
    if path:
        return FileBackend(path)
    return IseBackend(IseSettings.from_env())
