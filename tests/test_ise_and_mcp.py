"""ISE ERS client against a faithful mock of the ERS API, and the MCP server end to end."""

from __future__ import annotations

import json
import re

import anyio
import anyio.lowlevel
import httpx2
import pytest
from mcp import Client

from trustsec_agent.ise import FileBackend, IseBackend, IseClient, IseError, IseSettings
from trustsec_agent.mcp_server import PolicyContext, build_server
from trustsec_agent.sample import SAMPLE_INTENTS, enterprise_demo


@pytest.fixture
def anyio_backend():
    return "asyncio"


class FakeErs:
    """In-memory ERS: paginated SearchResult lists, per-id GETs, PUT/POST for cells and SGACLs."""

    def __init__(self, page_size: int = 5, fail_first: int = 0) -> None:
        m = enterprise_demo()
        self.sgt = {s.id: {"id": s.id, "name": s.name, "value": s.value, "description": s.description} for s in m.sgts}
        self.sgacl = {a.id: {"id": a.id, "name": a.name, "aclcontent": a.content, "ipVersion": "IP_AGNOSTIC"} for a in m.sgacls}
        self.egressmatrixcell = {
            c.id: {
                "id": c.id,
                "name": c.name,
                "sourceSgtId": c.src_id,
                "destinationSgtId": c.dst_id,
                "sgacls": list(c.sgacl_ids),
                "defaultRule": c.default_rule,
                "matrixCellStatus": c.status,
            }
            for c in m.cells
        }
        self.page_size = page_size
        self.fail_first = fail_first
        self.calls: list[str] = []
        self.wrapper = {"sgt": "Sgt", "sgacl": "Sgacl", "egressmatrixcell": "EgressMatrixCell"}

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.calls.append(f"{request.method} {request.url.path}")
        if self.fail_first > 0:
            self.fail_first -= 1
            return httpx2.Response(503, text="busy")
        if request.headers.get("authorization") != httpx2.BasicAuth("admin", "pw")._auth_header:
            return httpx2.Response(401)
        m = re.fullmatch(r"/ers/config/(\w+)(?:/([\w-]+))?", request.url.path)
        if not m:
            return httpx2.Response(404)
        res, oid = m.group(1), m.group(2)
        store = getattr(self, res)
        if request.method == "GET" and oid is None:
            page = int(request.url.params.get("page", "1"))
            ids = sorted(store)
            chunk = ids[(page - 1) * self.page_size : page * self.page_size]
            body = {"SearchResult": {"total": len(ids), "resources": [{"id": i, "name": store[i]["name"]} for i in chunk]}}
            if page * self.page_size < len(ids):
                body["SearchResult"]["nextPage"] = {
                    "href": f"https://ise.lab/ers/config/{res}?size={self.page_size}&page={page + 1}"
                }
            return httpx2.Response(200, json=body)
        if request.method == "GET":
            return httpx2.Response(200, json={self.wrapper[res]: store[oid]}) if oid in store else httpx2.Response(404)
        payload = json.loads(request.content)[self.wrapper[res]]
        if request.method == "PUT":
            store[oid].update(payload)
            return httpx2.Response(200, json={"UpdatedFieldsList": {}})
        if request.method == "POST":
            new_id = f"new-{len(store)}"
            store[new_id] = {**payload, "id": new_id}
            return httpx2.Response(201, headers={"Location": f"https://ise.lab/ers/config/{res}/{new_id}"})
        return httpx2.Response(405)


def settings(**kw):
    return IseSettings(host="ise.lab", username="admin", password="pw", **kw)


@pytest.mark.anyio
async def test_fetch_matrix_with_pagination():
    fake = FakeErs(page_size=4)
    async with IseClient(settings(), httpx2.MockTransport(fake.handler)) as c:
        m = await c.fetch_matrix()
    ref = enterprise_demo()
    assert len(m.sgts) == len(ref.sgts) and len(m.cells) == len(ref.cells)
    assert m.default_cell is not None and m.default_cell.default_rule == "PERMIT_IP"
    assert m.sgacl("Web_Only").content.startswith("permit tcp dst eq 443")
    assert any("page" in c or c.startswith("GET /ers/config/sgt") for c in fake.calls)


@pytest.mark.anyio
async def test_retries_transient_errors(monkeypatch):
    monkeypatch.setattr("trustsec_agent.ise.asyncio.sleep", lambda *_: anyio.lowlevel.checkpoint())
    fake = FakeErs(fail_first=2)
    async with IseClient(settings(), httpx2.MockTransport(fake.handler)) as c:
        ids = await c.list_ids("sgt")
    assert len(ids) == len(fake.sgt)


@pytest.mark.anyio
async def test_bad_credentials():
    fake = FakeErs()
    s = IseSettings(host="ise.lab", username="admin", password="wrong")
    async with IseClient(s, httpx2.MockTransport(fake.handler)) as c:
        with pytest.raises(IseError, match="401"):
            await c.list_ids("sgt")


@pytest.mark.anyio
async def test_ise_backend_writes():
    fake = FakeErs()
    be = IseBackend(settings(), httpx2.MockTransport(fake.handler))
    r = await be.set_cell("Guests", "PCI_Servers", ["Deny_IP_Log"], "DENY_IP", "ENABLED")
    assert r["created"]
    r = await be.set_cell("Employees", "PCI_Servers", ["Web_Only"], "DENY_IP", "MONITOR")
    assert r["updated"]
    m = await be.load()
    cell = m.cell(m.sgt("Employees"), m.sgt("PCI_Servers"))
    assert cell.status == "MONITOR" and cell.sgacl_ids == [m.sgacl("Web_Only").id]
    assert m.cell(m.sgt("Guests"), m.sgt("PCI_Servers")).default_rule == "DENY_IP"
    await be.set_sgacl("Web_Only", "permit tcp dst eq 443\ndeny ip log")
    assert (await be.load()).sgacl("Web_Only").content.endswith("deny ip log")
    with pytest.raises(ValueError):
        await be.set_cell("Guests", "PCI_Servers", [], "ALLOW", "ENABLED")


@pytest.mark.anyio
async def test_mcp_server_read_tools(tmp_path):
    snap = tmp_path / "m.json"
    enterprise_demo().save(snap)
    intents = tmp_path / "intents.yaml"
    intents.write_text(SAMPLE_INTENTS)
    server = build_server(PolicyContext(FileBackend(snap)), intents_path=str(intents), baseline_path=str(snap))
    async with Client(server) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert "what_if_flow" in names and "update_matrix_cell" not in names
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert tools["what_if_flow"].annotations.read_only_hint is True

        async def call(tool, **args):
            r = await c.call_tool(tool, args)
            assert not r.is_error, r.content
            text = "".join(b.text for b in r.content)
            return json.loads(text)

        v = await call("what_if_flow", src="Guests", dst="PCI_Servers", service="tcp/443")
        assert v["action"] == "permit" and v["decided_by"] == "default"
        cell = await call("get_matrix_cell", src="Employees", dst="PCI_Servers")
        assert cell["cell"]["sgacls"] == ["PCI_Allowed"]
        missing = await call("get_matrix_cell", src="Guests", dst="PCI_Servers")
        assert missing["cell"]["exists"] is False
        summary = await call("policy_summary")
        assert summary["findings"]["critical"] == 1
        intents_res = await call("check_zero_trust_intents")
        assert any(i["id"] == "ZT-01" and not i["passed"] for i in intents_res["results"])
        br = await call("blast_radius_of_group", src="Quarantined_Systems")
        assert br["reachable_groups"] > 5
        sim = await call("simulate_change", changes=[{"type": "set_default", "default_rule": "DENY_IP"}])
        assert sim["posture_score"]["after"] > sim["posture_score"]["before"]
        drift = await call("diff_against_baseline")
        assert drift["has_changes"] is False
        expl = await call("explain_sgacl", name="Audit_Read")
        assert expl["shadowed_lines"] == [2]
        bad = await c.call_tool("what_if_flow", {"src": "Ghost", "dst": "PCI_Servers", "service": "tcp/443"})
        assert bad.is_error and "unknown SGT" in bad.content[0].text
        prompts = await c.list_prompts()
        assert {p.name for p in prompts.prompts} >= {"zero_trust_review", "investigate_flow"}


@pytest.mark.anyio
async def test_mcp_write_tools_file_backend(tmp_path):
    snap = tmp_path / "m.json"
    enterprise_demo().save(snap)
    server = build_server(PolicyContext(FileBackend(snap)), enable_writes=True)
    async with Client(server) as c:
        r = await c.call_tool(
            "update_matrix_cell", {"src": "Guests", "dst": "PCI_Servers", "sgacls": ["Deny_IP_Log"], "default_rule": "DENY_IP"}
        )
        assert not r.is_error, r.content
        data = json.loads("".join(b.text for b in r.content))
        assert data["effective_access_changes"][0]["newly_denied"] == "all traffic"
        v = await c.call_tool("what_if_flow", {"src": "Guests", "dst": "PCI_Servers", "service": "tcp/443"})
        assert json.loads(v.content[0].text)["action"] == "deny"
        bad = await c.call_tool("update_sgacl", {"name": "Web_Only", "content": "permit tcp dst eqq 443"})
        assert bad.is_error and "refusing invalid SGACL" in bad.content[0].text


# ---------------------------------------------------------------- hardening (2026-11-21)


@pytest.mark.anyio
async def test_pagination_refuses_foreign_origin():
    hosts: list[str] = []

    def handler(request):
        hosts.append(request.url.host)
        body = {"SearchResult": {"resources": [{"id": "a"}], "nextPage": {"href": "https://evil.example/ers/config/sgt?page=2"}}}
        return httpx2.Response(200, json=body)

    async with IseClient(settings(), httpx2.MockTransport(handler)) as c:
        with pytest.raises(IseError, match="another origin"):
            await c.list_ids("sgt")
    assert hosts == ["ise.lab"]  # credentials never left for evil.example


@pytest.mark.anyio
async def test_pagination_loop_is_detected():
    def handler(request):
        body = {"SearchResult": {"resources": [], "nextPage": {"href": "https://ise.lab/ers/config/sgt?page=2"}}}
        return httpx2.Response(200, json=body)

    async with IseClient(settings(), httpx2.MockTransport(handler)) as c:
        with pytest.raises(IseError, match="does not terminate"):
            await c.list_ids("sgt")


def test_settings_refuse_cleartext_and_hide_password():
    with pytest.raises(IseError, match="http://"):
        IseSettings(host="http://ise.lab", username="admin", password="pw")
    s = IseSettings(host="ise.lab", username="admin", password="S3cret!")
    assert "S3cret" not in repr(s)


def test_retry_after_is_parsed_and_capped():
    from trustsec_agent.ise import MAX_RETRY_AFTER, _retry_after

    assert _retry_after("2", 1.0) == 2.0
    assert _retry_after("99999", 1.0) == MAX_RETRY_AFTER
    assert _retry_after("Wed, 21 Oct 2015 07:28:00 GMT", 1.0) == 0.0  # in the past
    assert _retry_after("soon", 4.0) == 4.0
    assert _retry_after(None, 1.0) == 1.0


@pytest.mark.anyio
async def test_backends_refuse_invalid_sgacl_writes(tmp_path):
    snap = tmp_path / "m.json"
    enterprise_demo().save(snap)
    be = FileBackend(snap)
    with pytest.raises(ValueError, match="refusing invalid SGACL"):
        await be.set_sgacl("Web_Only", "permit tcp dst eqq 443")
    from trustsec_agent.models import PolicyError

    with pytest.raises(PolicyError):
        await be.set_sgacl("Brand_New", "deny ip")
    fake = FakeErs()
    ise = IseBackend(settings(), httpx2.MockTransport(fake.handler))
    with pytest.raises(ValueError):
        await ise.set_sgacl("Bad Name!", "deny ip")
    assert not any(c.startswith("PUT") for c in fake.calls)


@pytest.mark.anyio
async def test_mcp_hardening(tmp_path):
    snap = tmp_path / "m.json"
    enterprise_demo().save(snap)
    secret = tmp_path / "outside"
    secret.mkdir()
    (secret / "x.json").write_text("{}")
    base = tmp_path / "baselines"
    base.mkdir()
    enterprise_demo().save(base / "approved.json")
    server = build_server(PolicyContext(FileBackend(snap)), enable_writes=True, baseline_dir=str(base))
    async with Client(server) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert tools["update_sgacl"].annotations.destructive_hint is True

        ok = await c.call_tool("diff_against_baseline", {"baseline_snapshot": "approved.json"})
        assert not ok.is_error, ok.content
        for bad in (str(secret / "x.json"), "../outside/x.json", "approved.txt", "missing.json"):
            r = await c.call_tool("diff_against_baseline", {"baseline_snapshot": bad})
            assert r.is_error, bad

        r = await c.call_tool("check_zero_trust_intents", {"intents_yaml": "x" * (300 * 1024)})
        assert r.is_error and "too large" in r.content[0].text
        r = await c.call_tool("simulate_change", {"changes": [{"type": "set_default"}] * 201})
        assert r.is_error and "too many" in r.content[0].text
        r = await c.call_tool("simulate_change", {"changes": [{"type": "set_cell", "src": "Guests"}]})
        assert r.is_error and "missing field" in r.content[0].text
        r = await c.call_tool("what_if_flow", {"src": "G" * 300, "dst": "PCI_Servers", "service": "tcp/443"})
        assert r.is_error and "too long" in r.content[0].text
        r = await c.call_tool("update_sgacl", {"name": "Brand_New", "content": "deny ip"})
        assert r.is_error and "unknown SGACL" in r.content[0].text

    nobase = build_server(PolicyContext(FileBackend(snap)))
    async with Client(nobase) as c:
        r = await c.call_tool("diff_against_baseline", {"baseline_snapshot": str(snap)})
        assert r.is_error and "disabled" in r.content[0].text


@pytest.mark.anyio
async def test_http_transport_policy_and_bearer_auth():
    from trustsec_agent.mcp_server import BearerAuth, http_app, is_loopback

    server = build_server(PolicyContext(FileBackend("unused.json")))
    assert is_loopback("127.0.0.1") and is_loopback("localhost") and is_loopback("::1") and not is_loopback("0.0.0.0")
    with pytest.raises(ValueError, match="TSA_HTTP_TOKEN"):
        http_app(server, "0.0.0.0", None)
    with pytest.raises(ValueError, match="at least"):
        http_app(server, "0.0.0.0", "short")
    assert isinstance(http_app(server, "0.0.0.0", "t" * 32), BearerAuth)

    reached: list[str] = []

    async def inner(scope, receive, send):
        reached.append(scope["type"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    app = BearerAuth(inner, "t" * 32)

    async def call(headers):
        sent = []

        async def send(msg):
            sent.append(msg)

        async def receive():
            return {"type": "http.request", "body": b""}

        await app({"type": "http", "headers": headers}, receive, send)
        return sent[0]["status"]

    assert await call([]) == 401
    assert await call([(b"authorization", b"Bearer wrong")]) == 401
    assert await call([(b"authorization", ("Bearer " + "t" * 32).encode())]) == 200
    assert reached == ["http"]


# ---------------------------------------------------------------- review findings (2026-11-22)


def test_baseline_name_is_checked_before_filesystem_access(tmp_path, monkeypatch):
    from pathlib import Path

    from trustsec_agent.mcp_server import _resolve_baseline

    def boom(self, *a, **k):
        raise AssertionError("resolve() must not run for a rejected name")

    monkeypatch.setattr(Path, "resolve", boom)
    for bad in (r"\\evil\share\a.json", "//evil/share/a.json", "C:x.json", "../x.json", "sub/x.json", "x.txt"):
        with pytest.raises(ValueError, match="bare file name"):
            _resolve_baseline(bad, tmp_path)


def test_settings_reject_userinfo_and_paths():
    for host in ("https://user:pw@ise.lab", "user@ise.lab", "ise.lab/ers", "ftp://ise.lab"):
        with pytest.raises(IseError):
            IseSettings(host=host, username="admin", password="pw")
    s = IseSettings(host="https://ise.lab/", username="admin", password="pw")
    assert s.host == "ise.lab" and s.base_url == "https://ise.lab"


@pytest.mark.anyio
async def test_pagination_refuses_path_traversal():
    def handler(request):
        body = {"SearchResult": {"resources": [], "nextPage": {"href": "https://ise.lab/ers/config/../../admin/API"}}}
        return httpx2.Response(200, json=body)

    async with IseClient(settings(), httpx2.MockTransport(handler)) as c:
        with pytest.raises(IseError, match="outside /ers/config"):
            await c.list_ids("sgt")


@pytest.mark.anyio
async def test_post_is_not_retried_after_ambiguous_failure(monkeypatch):
    monkeypatch.setattr("trustsec_agent.ise.asyncio.sleep", lambda *_: anyio.lowlevel.checkpoint())
    posts = []

    def handler(request):
        posts.append(request.method)
        return httpx2.Response(500, text="boom")

    async with IseClient(settings(), httpx2.MockTransport(handler)) as c:
        with pytest.raises(IseError, match="500"):
            await c._request("POST", "/ers/config/egressmatrixcell", content="{}")
    assert posts == ["POST"]


@pytest.mark.anyio
async def test_ise_backend_refuses_any_to_group_cell():
    fake = FakeErs()
    be = IseBackend(settings(), httpx2.MockTransport(fake.handler))
    with pytest.raises(ValueError, match="ANY"):
        await be.set_cell("ANY", "PCI_Servers", [], "DENY_IP", "ENABLED")
    with pytest.raises(ValueError, match="list"):
        await be.set_cell("Guests", "PCI_Servers", "Deny_IP_Log", "DENY_IP", "ENABLED")
    assert not any(c.startswith(("PUT", "POST")) for c in fake.calls)


@pytest.mark.anyio
async def test_bearer_auth_refuses_websocket_and_accepts_lowercase_scheme():
    from trustsec_agent.mcp_server import BearerAuth

    reached = []

    async def inner(scope, receive, send):
        reached.append(scope["type"])

    app = BearerAuth(inner, "t" * 32)
    sent = []

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {}

    await app({"type": "websocket", "headers": []}, receive, send)
    assert sent == [{"type": "websocket.close", "code": 1008}] and reached == []
    await app({"type": "http", "headers": [(b"authorization", b"bearer " + b"t" * 32)]}, receive, send)
    await app({"type": "lifespan"}, receive, send)
    assert reached == ["http", "lifespan"]


@pytest.mark.anyio
async def test_writes_refuse_stale_preview(tmp_path):
    from trustsec_agent.ise import StalePolicyError

    snap = tmp_path / "m.json"
    enterprise_demo().save(snap)
    be = FileBackend(snap)
    approved = (await be.load()).version  # what the human reviewed
    # someone else changes an SGACL the cell relies on after the preview was approved
    await be.set_sgacl("Deny_IP_Log", "permit ip")
    with pytest.raises(StalePolicyError, match="changed since"):
        await be.set_cell("Guests", "PCI_Servers", ["Deny_IP_Log"], "DENY_IP", "ENABLED", expected_version=approved)
    m = await be.load()
    assert m.cell(m.sgt("Guests"), m.sgt("PCI_Servers")) is None  # nothing written
    r = await be.set_cell("Guests", "PCI_Servers", ["Deny_IP_Log"], "DENY_IP", "ENABLED", expected_version=m.version)
    assert r["updated"]

    fake = FakeErs()
    ise = IseBackend(settings(), httpx2.MockTransport(fake.handler))
    with pytest.raises(StalePolicyError):
        await ise.set_cell("Guests", "PCI_Servers", ["Deny_IP_Log"], "DENY_IP", "ENABLED", expected_version="sha256:old")
    assert not any(c.startswith(("PUT", "POST")) for c in fake.calls)
    current = (await ise.load()).version
    r = await ise.set_cell("Employees", "PCI_Servers", ["Web_Only"], "DENY_IP", "ENABLED", expected_version=current)
    assert r["updated"] and any(c.startswith("PUT") for c in fake.calls)


def test_policy_version_ignores_metadata_and_tracks_content():
    m = enterprise_demo()
    m2 = m.copy()
    m2.captured_at, m2.source = "2030-01-01T00:00:00+00:00", "elsewhere"
    assert m.version == m2.version and m.version.startswith("sha256:")
    from trustsec_agent.diff import apply_change

    changed = apply_change(m, {"type": "set_sgacl", "name": "Web_Only", "content": "deny ip"})
    assert changed.version != m.version


@pytest.mark.anyio
async def test_mcp_preview_version_round_trip(tmp_path):
    snap = tmp_path / "m.json"
    enterprise_demo().save(snap)
    server = build_server(PolicyContext(FileBackend(snap)), enable_writes=True)
    change = {"type": "set_cell", "src": "Guests", "dst": "PCI_Servers", "sgacls": ["Deny_IP_Log"], "default_rule": "DENY_IP"}
    args = {k: v for k, v in change.items() if k != "type"}
    async with Client(server) as c:
        sim = json.loads((await c.call_tool("simulate_change", {"changes": [change]})).content[0].text)
        version = sim["policy_version"]
        # an out-of-band edit after the preview (another admin)
        await FileBackend(snap).set_sgacl("Web_Only", "permit ip")
        stale = await c.call_tool("update_matrix_cell", {**args, "expected_version": version})
        assert stale.is_error and "changed since" in stale.content[0].text
        sim = json.loads((await c.call_tool("simulate_change", {"changes": [change]})).content[0].text)
        ok = await c.call_tool("update_matrix_cell", {**args, "expected_version": sim["policy_version"]})
        assert not ok.is_error and "warning" not in json.loads(ok.content[0].text)
        unchecked = await c.call_tool("update_sgacl", {"name": "Web_Only", "content": "permit tcp dst eq 443\ndeny ip"})
        assert not unchecked.is_error and "expected_version" in json.loads(unchecked.content[0].text)["warning"]
