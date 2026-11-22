import json

from typer.testing import CliRunner

from trustsec_agent.cli import app

runner = CliRunner()


def test_cli_end_to_end(tmp_path):
    r = runner.invoke(app, ["sample", str(tmp_path)])
    assert r.exit_code == 0
    snap, intents = tmp_path / "demo-matrix.json", tmp_path / "intents.yaml"

    r = runner.invoke(app, ["whatif", "Guests", "PCI_Servers", "tcp/443", "-s", str(snap), "-f", "json"])
    assert r.exit_code == 0 and json.loads(r.stdout)["action"] == "permit"

    r = runner.invoke(app, ["analyze", "-s", str(snap), "-f", "sarif", "-o", str(tmp_path / "out.sarif")])
    assert r.exit_code == 0 and json.loads((tmp_path / "out.sarif").read_text())["version"] == "2.1.0"

    r = runner.invoke(app, ["analyze", "-s", str(snap), "-i", str(intents), "--fail-on", "critical", "--no-grid"])
    assert r.exit_code == 1 and "policy gate failed" in r.output

    r = runner.invoke(app, ["intents", str(intents), "-s", str(snap)])
    assert r.exit_code == 1 and "FAIL  ZT-01" in r.stdout

    changes = tmp_path / "c.yaml"
    changes.write_text("changes:\n  - {type: set_default, default_rule: DENY_IP}\n")
    r = runner.invoke(app, ["simulate", str(changes), "-s", str(snap), "--save", str(tmp_path / "after.json")])
    assert r.exit_code == 0 and "Posture score" in r.stdout

    r = runner.invoke(app, ["diff", str(snap), str(tmp_path / "after.json"), "--fail-on-exposure"])
    assert r.exit_code == 0
    r = runner.invoke(app, ["diff", str(tmp_path / "after.json"), str(snap), "--fail-on-exposure"])
    assert r.exit_code == 1 and "increases exposure" in r.stdout

    r = runner.invoke(app, ["whatif", "Ghost", "PCI_Servers", "tcp/443", "-s", str(snap)])
    assert r.exit_code == 2 and "unknown SGT" in r.output


def test_lint(tmp_path):
    f = tmp_path / "acl.txt"
    f.write_text("permit tcp dst eq 443\npermit tcp dst eqq 80\ndeny ip\n")
    r = runner.invoke(app, ["lint", str(f)])
    assert r.exit_code == 1 and "ERROR" in r.stdout


def test_live_mode_without_env(monkeypatch):
    for v in ("ISE_HOST", "ISE_USERNAME", "ISE_PASSWORD", "TSA_SNAPSHOT"):
        monkeypatch.delenv(v, raising=False)
    r = runner.invoke(app, ["matrix"])
    assert r.exit_code == 2 and "ISE_HOST" in r.output


def test_cli_missing_files_exit_cleanly(tmp_path):
    runner.invoke(app, ["sample", str(tmp_path)])
    snap = tmp_path / "demo-matrix.json"
    for args in (
        ["intents", str(tmp_path / "nope.yaml"), "-s", str(snap)],
        ["diff", str(tmp_path / "nope.json"), str(snap)],
        ["lint", str(tmp_path / "nope.txt")],
        ["analyze", "-s", str(snap), "-f", "html"],
    ):
        r = runner.invoke(app, args)
        assert r.exit_code == 2 and "error:" in r.output and "Traceback" not in r.output, args


def test_cli_serve_refuses_unauthenticated_remote_http(tmp_path, monkeypatch):
    monkeypatch.delenv("TSA_HTTP_TOKEN", raising=False)
    runner.invoke(app, ["sample", str(tmp_path)])
    r = runner.invoke(app, ["serve", "-s", str(tmp_path / "demo-matrix.json"), "-t", "streamable-http", "--host", "0.0.0.0"])
    assert r.exit_code == 2 and "TSA_HTTP_TOKEN" in r.output
