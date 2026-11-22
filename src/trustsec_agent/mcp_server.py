"""MCP server: gives AI agents grounded, deterministic TrustSec answers instead of guesses.

Every answer comes from the policy engine (exact first-match evaluation over
the live ISE matrix or a snapshot), so an agent can explain *why* a flow is
permitted, check Zero Trust intents and simulate fixes before proposing them.

Write tools are OFF unless TSA_ENABLE_WRITES=true. They are designed to sit
behind mcp-guardrail-gateway, which adds human approval, snapshot, verify and
automatic rollback (see the gateway's examples/gateway-trustsec.yaml).

Network exposure: stdio by default. streamable-http binds 127.0.0.1 (with the SDK's
DNS-rebinding protection). Binding any other address requires TSA_HTTP_TOKEN, and
every request must then carry `Authorization: Bearer <token>`.
"""

from __future__ import annotations

import functools
import hmac
import ipaddress
import json
import os
import re
import time
from collections.abc import Awaitable, Callable, MutableMapping
from pathlib import Path
from typing import Any

import yaml
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import __version__
from .acl import evaluate_aces, parse_service, parse_sgacl
from .analyzers import SEVERITIES, analyze, blast_radius, sgt_summary, who_can_reach
from .diff import diff, simulate
from .evaluator import evaluate_flow, reachability
from .intent import check_intents, intents_from_data, load_intents
from .ise import Backend, IseError, backend_from_env, check_version, validate_sgacl_content
from .models import Matrix, PolicyError

# Overwriting a cell or SGACL replaces the previous policy, so clients should ask before running it.
READ = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=True)

# Input limits: an agent (or a prompt injection steering it) must not be able to exhaust the server.
MAX_ARG_CHARS = 256  # group names, services, SGACL names, severities
MAX_INTENTS_YAML = 256 * 1024
MAX_CHANGES = 200
MAX_INTENTS = 500
MAX_INTENT_PAIRS = 100_000
MAX_SGACL_CHARS = 64 * 1024
MAX_SGACL_ACES = 1000
MIN_TOKEN_CHARS = 32

INSTRUCTIONS = """\
TrustSec Policy Agent: authoritative answers about the Cisco ISE TrustSec egress matrix.
Never guess whether traffic is allowed: call what_if_flow or effective_access.
Group names are SGT names (e.g. Employees) or numeric tags (e.g. 4).
Services are written tcp/443, udp/53 or icmp.
Before proposing any policy change, run simulate_change and show the effective-access
diff and new findings to the user. When applying it, pass simulate_change's policy_version
as expected_version so nothing changed since the user reviewed it. MONITOR cells log but do not drop traffic."""


class PolicyContext:
    def __init__(self, backend: Backend, ttl_seconds: float = 300.0) -> None:
        self.backend = backend
        self.ttl = ttl_seconds
        self._matrix: Matrix | None = None
        self._loaded = 0.0

    async def matrix(self, refresh: bool = False) -> Matrix:
        if refresh or self._matrix is None or time.monotonic() - self._loaded > self.ttl:
            self._matrix = await self.backend.load()
            self._loaded = time.monotonic()
        return self._matrix

    def invalidate(self) -> None:
        self._matrix = None


def _friendly(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Turn expected failures (bad group name, invalid service, ISE errors) into messages the agent can act on."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        for k, v in kwargs.items():
            if isinstance(v, str) and len(v) > MAX_ARG_CHARS and k not in ("intents_yaml", "content"):
                raise ToolError(f"argument '{k}' is too long (max {MAX_ARG_CHARS} characters)")
        try:
            return await fn(*args, **kwargs)
        except PolicyError as exc:
            raise ToolError(str(exc).strip("'\"")) from exc
        except KeyError as exc:
            raise ToolError(f"missing field {exc}") from exc
        except yaml.YAMLError as exc:
            raise ToolError(f"invalid YAML: {str(exc).splitlines()[0]}") from exc
        except FileNotFoundError as exc:  # never reveal server directory layout
            raise ToolError(f"file not found: {Path(exc.filename or '?').name}") from exc
        except (ValueError, TypeError, IseError) as exc:
            raise ToolError(str(exc).strip("'\"")) from exc

    return wrapper


_BASELINE_NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json\Z", re.IGNORECASE)


def _baseline_root(baseline_path: str | None, baseline_dir: str | None) -> Path | None:
    if baseline_dir:
        return Path(baseline_dir).resolve()
    if baseline_path:
        return Path(baseline_path).resolve().parent
    return None


def _resolve_baseline(requested: str, root: Path | None) -> Path:
    """A caller-supplied baseline must be a bare .json file name inside the configured baseline directory.

    Without this, the tool would read any path on the server and act as a file-existence oracle. The name is checked
    lexically *before* any filesystem access: resolving a UNC path (\\\\host\\share) would already open an SMB connection
    and leak NTLM credentials to that host.
    """
    if root is None:
        raise ValueError("custom baseline paths are disabled; set TSA_BASELINE (or TSA_BASELINE_DIR) on the server")
    if not _BASELINE_NAME.match(requested) or ".." in requested:
        raise ValueError("baseline_snapshot must be a bare file name like approved.json (no paths)")
    path = (root / requested).resolve()  # resolve again to catch symlinks pointing outside the directory
    if not path.is_relative_to(root):
        raise ValueError(f"baseline must be a .json snapshot inside the configured baseline directory ({root.name}/)")
    if not path.is_file():
        raise ValueError(f"baseline snapshot '{path.name}' not found in the baseline directory")
    return path


def _write_result(result: dict[str, Any], expected_version: str | None) -> dict[str, Any]:
    if expected_version is None:
        result["warning"] = (
            "written without expected_version: concurrent changes made after the preview were not checked. "
            "Pass the policy_version from simulate_change."
        )
    return result


def _check_sgacl_content_size(content: str) -> None:
    if len(content) > MAX_SGACL_CHARS:
        raise ValueError(f"SGACL content is too large (max {MAX_SGACL_CHARS // 1024} KB)")
    if len(parse_sgacl(content)) > MAX_SGACL_ACES:
        raise ValueError(f"SGACL has too many ACEs (max {MAX_SGACL_ACES})")


def _check_sgacl_sizes(changes: list[Any]) -> None:
    for ch in changes:
        if isinstance(ch, dict) and isinstance(ch.get("content"), str):
            _check_sgacl_content_size(ch["content"])


def _cell_view(m: Matrix, src: str, dst: str) -> dict[str, Any]:
    s, d = m.sgt(src), m.sgt(dst)
    cell = m.cell(s, d)
    acl_by_id = m.sgacl_by_id
    if cell is None:
        view = {"exists": False, "sgacls": [], "default_rule": "NONE", "status": "DISABLED", "sgacl_content": {}}
    else:
        view = {
            "exists": True,
            "id": cell.id,
            "sgacls": [acl_by_id[i].name if i in acl_by_id else f"<missing {i}>" for i in cell.sgacl_ids],
            "default_rule": cell.default_rule,
            "status": cell.status,
            "sgacl_content": {acl_by_id[i].name: acl_by_id[i].content for i in cell.sgacl_ids if i in acl_by_id},
        }
    return {"src": s.name, "dst": d.name, "cell": view, "effective_access": reachability(m, s, d).to_dict()}


def build_server(
    ctx: PolicyContext,
    enable_writes: bool = False,
    intents_path: str | None = None,
    baseline_path: str | None = None,
    baseline_dir: str | None = None,
) -> MCPServer:
    mcp = MCPServer("trustsec-policy-agent", instructions=INSTRUCTIONS, version=__version__)
    baseline_root = _baseline_root(baseline_path, baseline_dir)

    @mcp.tool(annotations=READ)
    @_friendly
    async def refresh_policy() -> dict[str, Any]:
        """Reload the TrustSec matrix from ISE (or the snapshot) and return a posture summary."""
        return analyze(await ctx.matrix(refresh=True)).summary()

    @mcp.tool(annotations=READ)
    @_friendly
    async def policy_summary() -> dict[str, Any]:
        """Zero Trust posture score, segmentation ratio and finding counts for the current matrix."""
        return analyze(await ctx.matrix()).summary()

    @mcp.tool(annotations=READ)
    @_friendly
    async def list_groups() -> dict[str, Any]:
        """List security groups (SGTs) with tag value and how many matrix cells reference them."""
        m = await ctx.matrix()
        return {"groups": [sgt_summary(m, s) for s in m.tag_sgts]}

    @mcp.tool(annotations=READ)
    @_friendly
    async def get_matrix_cell(src: str, dst: str) -> dict[str, Any]:
        """Show the configured cell for a source/destination group (SGACLs, catch-all, status) and its effective access."""
        return _cell_view(await ctx.matrix(), src, dst)

    @mcp.tool(annotations=READ)
    @_friendly
    async def what_if_flow(src: str, dst: str, service: str) -> dict[str, Any]:
        """Is this flow permitted? Returns the decision, the exact SGACL line that decides it and whether it is enforced.

        service: tcp/443, udp/53, icmp, or a well-known name like ssh or https.
        """
        m = await ctx.matrix()
        proto, port = parse_service(service)
        return evaluate_flow(m, m.sgt(src), m.sgt(dst), proto, port).to_dict()

    @mcp.tool(annotations=READ)
    @_friendly
    async def effective_access(src: str, dst: str) -> dict[str, Any]:
        """Everything a source group can send to a destination group, computed exactly over all ports and protocols."""
        m = await ctx.matrix()
        return reachability(m, m.sgt(src), m.sgt(dst)).to_dict()

    @mcp.tool(annotations=READ)
    @_friendly
    async def find_sources_reaching(dst: str, service: str | None = None) -> dict[str, Any]:
        """Which groups can reach a destination group (optionally on one service), on the wire."""
        m = await ctx.matrix()
        proto, port = parse_service(service) if service else (None, None)
        return {"dst": m.sgt(dst).name, "service": service, "sources": who_can_reach(m, m.sgt(dst), proto, port)}

    @mcp.tool(annotations=READ)
    @_friendly
    async def blast_radius_of_group(src: str) -> dict[str, Any]:
        """If an endpoint in this group is compromised, which groups and services can it reach?"""
        m = await ctx.matrix()
        rows = blast_radius(m, m.sgt(src))
        return {"src": m.sgt(src).name, "reachable_groups": len(rows), "reachable": rows}

    @mcp.tool(annotations=READ)
    @_friendly
    async def analyze_policy(min_severity: str = "low") -> dict[str, Any]:
        """Run all policy analyzers (TS001-TS017): permissive defaults, shadowed ACEs, monitor cells, leaks, broken refs."""
        if min_severity not in SEVERITIES:
            raise ValueError(f"min_severity must be one of {SEVERITIES}")
        a = analyze(await ctx.matrix())
        return {"summary": a.summary(), "findings": [f.to_dict() for f in a.at_or_above(min_severity)]}

    @mcp.tool(annotations=READ)
    @_friendly
    async def check_zero_trust_intents(intents_yaml: str | None = None) -> dict[str, Any]:
        """Verify declared Zero Trust intents (deny / allow_only / must_allow). Uses TSA_INTENTS if no YAML is given.

        A result with non-empty `caveats` depends on unparseable or approximated ACEs: verify it on the device.
        """
        if intents_yaml:
            if len(intents_yaml) > MAX_INTENTS_YAML:
                raise ValueError(f"intents_yaml is too large (max {MAX_INTENTS_YAML // 1024} KB)")
            intents = intents_from_data(yaml.safe_load(intents_yaml))
        elif intents_path:
            intents = load_intents(intents_path)
        else:
            raise ValueError("pass intents_yaml or set TSA_INTENTS to an intents file")
        results = check_intents(await ctx.matrix(), intents, max_intents=MAX_INTENTS, max_pairs=MAX_INTENT_PAIRS)
        return {"passed": sum(r.passed for r in results), "total": len(results), "results": [r.to_dict() for r in results]}

    @mcp.tool(annotations=READ)
    @_friendly
    async def simulate_change(changes: list[dict[str, Any]]) -> dict[str, Any]:
        """Dry-run proposed changes and return the effective-access diff, new/resolved findings and score delta.

        Each change is one of:
        {"type":"set_cell","src":"Guests","dst":"PCI_Servers","sgacls":["Deny_IP_Log"],"default_rule":"DENY_IP","status":"ENABLED"}
        {"type":"delete_cell","src":...,"dst":...}
        {"type":"set_sgacl","name":"Web_Only","content":"permit tcp dst eq 443\\ndeny ip log"}
        {"type":"set_default","default_rule":"DENY_IP"}
        """
        if len(changes) > MAX_CHANGES:
            raise ValueError(f"too many changes in one simulation (max {MAX_CHANGES})")
        _check_sgacl_sizes(changes)
        m = await ctx.matrix(refresh=True)
        _, d = simulate(m, changes)
        # pass policy_version to update_matrix_cell / update_sgacl as expected_version: the write is refused if the
        # live policy changed after this preview was reviewed
        return {**d.to_dict(), "policy_version": m.version}

    @mcp.tool(annotations=READ)
    @_friendly
    async def diff_against_baseline(baseline_snapshot: str | None = None) -> dict[str, Any]:
        """Drift detection: effective-access differences between an approved baseline snapshot and the current matrix.

        baseline_snapshot: optional file name of another snapshot in the server's baseline directory.
        """
        if baseline_snapshot:
            path = _resolve_baseline(baseline_snapshot, baseline_root)
        elif baseline_path:
            path = Path(baseline_path)
        else:
            raise ValueError("no baseline configured: set TSA_BASELINE on the server")
        return diff(Matrix.load(path), await ctx.matrix(refresh=True)).to_dict()

    @mcp.tool(annotations=READ)
    @_friendly
    async def explain_sgacl(name: str) -> dict[str, Any]:
        """Parse an SGACL: each ACE, errors, shadowed lines and the total traffic it permits."""
        m = await ctx.matrix()
        acl = m.sgacl(name)
        res = evaluate_aces([a for a in acl.aces if not a.error])
        return {
            "name": acl.name,
            "aces": [
                {"line": a.line_no, "ace": a.raw, "matches": a.space.describe(), "error": a.error, "warnings": a.warnings}
                for a in acl.aces
            ],
            "permits": res.permitted.describe(),
            "unmatched_falls_to_catch_all": res.unmatched.describe(),
            "shadowed_lines": [a.line_no for a, _ in res.shadowed],
            "used_by_cells": [m.cell_label(c) for c in m.cells if acl.id in c.sgacl_ids],
        }

    if enable_writes:

        @mcp.tool(annotations=WRITE)
        @_friendly
        async def update_matrix_cell(
            src: str,
            dst: str,
            sgacls: list[str],
            default_rule: str = "DENY_IP",
            status: str = "ENABLED",
            expected_version: str | None = None,
        ) -> dict[str, Any]:
            """Create or update an egress matrix cell on ISE. Put this behind mcp-guardrail-gateway for approvals.

            default_rule: NONE | PERMIT_IP | DENY_IP. status: ENABLED | MONITOR | DISABLED.
            expected_version: the policy_version returned by simulate_change for the reviewed preview. The write is
            refused if the policy changed since then. Always pass it.
            """
            m = await ctx.matrix(refresh=True)
            _, d = simulate(
                m,
                [{"type": "set_cell", "src": src, "dst": dst, "sgacls": sgacls, "default_rule": default_rule, "status": status}],
            )
            check_version(m, expected_version)  # fail fast; the backend checks again against its own fetch
            result = await ctx.backend.set_cell(src, dst, sgacls, default_rule, status, expected_version=expected_version)
            ctx.invalidate()
            return _write_result(
                {**result, "effective_access_changes": [a.to_dict() for a in d.access], "new_findings": d.findings_new},
                expected_version,
            )

        @mcp.tool(annotations=WRITE)
        @_friendly
        async def update_sgacl(name: str, content: str, expected_version: str | None = None) -> dict[str, Any]:
            """Replace the ACE content of an existing SGACL. Refuses content with unparseable ACEs.

            expected_version: the policy_version returned by simulate_change for the reviewed preview (always pass it).
            """
            _check_sgacl_content_size(content)
            validate_sgacl_content(name, content)
            m = await ctx.matrix(refresh=True)
            m.sgacl(name)  # only existing SGACLs; creating one is a deliberate ISE admin action
            _, d = simulate(m, [{"type": "set_sgacl", "name": name, "content": content}])
            check_version(m, expected_version)
            result = await ctx.backend.set_sgacl(name, content, expected_version=expected_version)
            ctx.invalidate()
            return _write_result({**result, "effective_access_changes": [a.to_dict() for a in d.access]}, expected_version)

    @mcp.prompt()
    def zero_trust_review() -> str:
        """Guided Zero Trust review of the TrustSec matrix."""
        return (
            "Review our TrustSec policy for Zero Trust gaps. 1) Call policy_summary. 2) Call analyze_policy with "
            "min_severity='medium' and group findings by root cause. 3) If intents are configured, call "
            "check_zero_trust_intents. 4) For the top three risks, design the smallest fix and validate it with "
            "simulate_change; report the effective-access diff and score delta. Do not apply changes."
        )

    @mcp.prompt()
    def investigate_flow(src: str, dst: str, service: str) -> str:
        """Explain why a flow is allowed or blocked and what would change it."""
        return (
            f"Explain whether {src} can reach {dst} on {service}. Call what_if_flow and get_matrix_cell, quote the "
            f"deciding SGACL line, state whether it is enforced or in monitor mode, and if the user wants it "
            f"changed, propose a change and run simulate_change to show side effects."
        )

    return mcp


# ----------------------------------------------------------------------------- transport

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


class BearerAuth:
    """Pure-ASGI middleware: every HTTP request needs `Authorization: Bearer <token>` (constant-time comparison)."""

    def __init__(self, app: Callable[[Scope, Receive, Send], Awaitable[None]], token: str) -> None:
        self.app = app
        self._expected = token.encode()

    def _authorized(self, scope: Scope) -> bool:
        supplied = next((v for k, v in scope.get("headers", []) if k.lower() == b"authorization"), b"")
        scheme, _, credentials = supplied.partition(b" ")
        # compare_digest on both branches so a wrong scheme costs the same as a wrong token
        return hmac.compare_digest(credentials.strip(), self._expected) and scheme.lower() == b"bearer"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":  # websocket or anything future: authenticate or refuse
            if not self._authorized(scope):
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)
            return
        if not self._authorized(scope):
            body = json.dumps({"error": "unauthorized"}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"www-authenticate", b'Bearer realm="trustsec-policy-agent"'),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def is_loopback(host: str) -> bool:
    if host.strip().lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def http_app(server: MCPServer, host: str = "127.0.0.1", token: str | None = None) -> Any:
    """The streamable-http ASGI app with the transport security policy applied.

    Loopback: open (SDK DNS-rebinding protection on). Any other bind address: TSA_HTTP_TOKEN is mandatory.
    A configured token is always enforced.
    """
    if token is not None and len(token) < MIN_TOKEN_CHARS:
        raise ValueError(f"TSA_HTTP_TOKEN must be at least {MIN_TOKEN_CHARS} characters (e.g. `openssl rand -hex 32`)")
    if not is_loopback(host) and not token:
        raise ValueError(
            f"refusing to serve MCP over HTTP on {host} without authentication: set TSA_HTTP_TOKEN "
            "(clients send 'Authorization: Bearer <token>'), or bind 127.0.0.1 behind a gateway/reverse proxy"
        )
    app = server.streamable_http_app(host=host)
    return BearerAuth(app, token) if token else app


def run_server(server: MCPServer, transport: str = "stdio", host: str = "127.0.0.1", port: int = 8000) -> None:
    """Single entry point for `tsagent serve` and `trustsec-mcp`."""
    if transport == "stdio":
        server.run("stdio")
        return
    if transport != "streamable-http":
        raise ValueError("transport must be stdio or streamable-http")
    import uvicorn

    app = http_app(server, host, os.environ.get("TSA_HTTP_TOKEN") or None)
    uvicorn.run(app, host=host, port=port, log_level="info", server_header=False)


def main() -> None:  # pragma: no cover
    import argparse
    import sys

    p = argparse.ArgumentParser(description="TrustSec Policy Agent MCP server")
    p.add_argument("--transport", choices=["stdio", "streamable-http"], default=os.environ.get("TSA_TRANSPORT", "stdio"))
    p.add_argument("--host", default=os.environ.get("TSA_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("TSA_PORT", "8000")))
    p.add_argument("--snapshot", default=os.environ.get("TSA_SNAPSHOT"))
    args = p.parse_args()
    try:
        ctx = PolicyContext(backend_from_env(args.snapshot), float(os.environ.get("TSA_CACHE_SECONDS", "300")))
        server = build_server(
            ctx,
            enable_writes=os.environ.get("TSA_ENABLE_WRITES", "false").lower() == "true",
            intents_path=os.environ.get("TSA_INTENTS"),
            baseline_path=os.environ.get("TSA_BASELINE"),
            baseline_dir=os.environ.get("TSA_BASELINE_DIR"),
        )
        run_server(server, args.transport, args.host, args.port)
    except (IseError, ValueError) as exc:
        sys.exit(f"error: {exc}")


if __name__ == "__main__":  # pragma: no cover
    main()
