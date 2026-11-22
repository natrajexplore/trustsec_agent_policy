"""`tsagent` command line."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import anyio
import typer
import yaml

from . import __version__
from .acl import evaluate_aces, parse_service, parse_sgacl
from .analyzers import SEVERITIES, analyze, blast_radius, who_can_reach
from .diff import diff, simulate
from .evaluator import evaluate_flow, reachability
from .intent import check_intents, load_intents
from .ise import IseBackend, IseError, IseSettings
from .models import Matrix, PolicyError
from .report import as_json, diff_markdown, markdown, matrix_grid, sarif
from .sample import SAMPLE_INTENTS, enterprise_demo

app = typer.Typer(
    help="TrustSec Policy Agent: effective-access analysis, Zero Trust intents and what-if for Cisco ISE.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)

SnapOpt = Annotated[
    Path | None,
    typer.Option(
        "--snapshot", "-s", envvar="TSA_SNAPSHOT", help="Matrix snapshot JSON. Omit to read live from ISE (ISE_* env vars)."
    ),
]
FormatOpt = Annotated[str, typer.Option("--format", "-f", help="text | json")]


def _matrix(snapshot: Path | None) -> Matrix:
    try:
        if snapshot:
            return Matrix.load(snapshot)
        return anyio.run(IseBackend(IseSettings.from_env()).load)
    except (IseError, ValueError, FileNotFoundError) as exc:
        typer.secho(f"error: {exc}", fg="red", err=True)
        raise typer.Exit(2) from exc


def _utf8_stdio() -> None:
    """Reports contain arrows and emoji. On Windows a redirected stdout defaults to a legacy code page and would crash."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            pass


@app.callback()
def _main() -> None:
    _utf8_stdio()


def _out(data: Any, output: Path | None = None) -> None:
    text = data if isinstance(data, str) else json.dumps(data, indent=2, default=str)
    if output:
        # LF everywhere, so generated reports are byte-identical across operating systems
        output.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8", newline="\n")
        typer.secho(f"wrote {output}", fg="green", err=True)
    else:
        typer.echo(text)


def _guard(fn: Any) -> Any:
    """Expected failures (bad input, missing files, ISE errors) exit 2 with one clear line instead of a traceback."""
    import functools

    @functools.wraps(fn)
    def wrapper(*a: Any, **kw: Any) -> Any:
        try:
            return fn(*a, **kw)
        except PolicyError as exc:
            typer.secho(f"error: {str(exc).strip(chr(34) + chr(39))}", fg="red", err=True)
            raise typer.Exit(2) from exc
        except yaml.YAMLError as exc:
            typer.secho(f"error: invalid YAML: {str(exc).splitlines()[0]}", fg="red", err=True)
            raise typer.Exit(2) from exc
        except KeyError as exc:
            typer.secho(f"error: missing field {exc}", fg="red", err=True)
            raise typer.Exit(2) from exc
        except (ValueError, TypeError, IseError, OSError) as exc:
            msg = f"{exc.strerror}: {exc.filename}" if isinstance(exc, OSError) and exc.filename else str(exc)
            typer.secho(f"error: {msg}", fg="red", err=True)
            raise typer.Exit(2) from exc

    return wrapper


def _check_format(fmt: str, allowed: tuple[str, ...]) -> None:
    if fmt not in allowed:
        raise ValueError(f"--format must be one of: {', '.join(allowed)}")


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command()
def sample(directory: Annotated[Path, typer.Argument()] = Path(".")) -> None:
    """Write a realistic demo matrix (demo-matrix.json) and intents (intents.yaml) to explore without ISE."""
    directory.mkdir(parents=True, exist_ok=True)
    enterprise_demo().save(directory / "demo-matrix.json")
    (directory / "intents.yaml").write_text(SAMPLE_INTENTS, encoding="utf-8")
    typer.secho(f"wrote {directory / 'demo-matrix.json'} and {directory / 'intents.yaml'}", fg="green")


@app.command()
@_guard
def fetch(output: Annotated[Path, typer.Option("--output", "-o")] = Path("trustsec-matrix.json")) -> None:
    """Export the live ISE TrustSec matrix (SGTs, SGACLs, cells) to a snapshot file."""
    m = _matrix(None)
    m.save(output)
    typer.secho(f"saved {len(m.sgts)} SGTs, {len(m.sgacls)} SGACLs, {len(m.cells)} cells to {output}", fg="green")


@app.command("analyze")
@_guard
def analyze_cmd(
    snapshot: SnapOpt = None,
    fmt: Annotated[str, typer.Option("--format", "-f", help="markdown | json | sarif")] = "markdown",
    intents: Annotated[Path | None, typer.Option("--intents", "-i", envvar="TSA_INTENTS")] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    fail_on: Annotated[
        str | None, typer.Option(help="Exit 1 if any finding at/above this severity (or a failed intent) exists. For CI.")
    ] = None,
    no_grid: Annotated[bool, typer.Option("--no-grid")] = False,
) -> None:
    """Analyze the matrix: posture score, findings, intents. Use --format sarif for GitHub code scanning."""
    _check_format(fmt, ("markdown", "json", "sarif"))
    if fail_on and fail_on not in SEVERITIES:
        raise ValueError(f"--fail-on must be one of {SEVERITIES}")
    m = _matrix(snapshot)
    a = analyze(m)
    ir = check_intents(m, load_intents(intents)) if intents else None
    if fmt == "markdown":
        _out(markdown(a, ir, include_grid=not no_grid), output)
    elif fmt == "json":
        _out(as_json(a, ir), output)
    else:
        _out(sarif(a, str(snapshot or "trustsec-matrix.json"), ir), output)
    if fail_on:
        failing = a.at_or_above(fail_on)
        failed_intents = [i for i in (ir or []) if not i.passed]
        if failing or failed_intents:
            typer.secho(
                f"policy gate failed: {len(failing)} finding(s) >= {fail_on}, {len(failed_intents)} intent(s) failing",
                fg="red",
                err=True,
            )
            raise typer.Exit(1)


@app.command()
@_guard
def whatif(src: str, dst: str, service: str, snapshot: SnapOpt = None, fmt: FormatOpt = "text") -> None:
    """Is SRC -> DST on SERVICE (tcp/443, udp/53, icmp, ssh) permitted, and which SGACL line decides it?"""
    m = _matrix(snapshot)
    proto, port = parse_service(service)
    v = evaluate_flow(m, m.sgt(src), m.sgt(dst), proto, port)
    if fmt == "json":
        _out(v.to_dict())
        return
    color = "green" if v.enforced_action == "permit" else "red"
    typer.secho(f"{v.enforced_action.upper()}  {v.to_dict()['flow']}", fg=color, bold=True)
    typer.echo(v.explanation)


@app.command()
@_guard
def reach(src: str, dst: str, snapshot: SnapOpt = None, fmt: FormatOpt = "text") -> None:
    """Everything SRC can send to DST (exact, all ports/protocols)."""
    m = _matrix(snapshot)
    r = reachability(m, m.sgt(src), m.sgt(dst))
    if fmt == "json":
        _out(r.to_dict())
        return
    typer.echo(f"{r.src.name} -> {r.dst.name}: {r.enforced_permitted.describe()}  (decided by {r.via})")
    for n in r.notes:
        typer.echo(f"  note: {n}")


@app.command("who-can-reach")
@_guard
def who_can_reach_cmd(
    dst: str, service: Annotated[str | None, typer.Option()] = None, snapshot: SnapOpt = None, fmt: FormatOpt = "text"
) -> None:
    """Which groups can reach DST (optionally on --service)?"""
    m = _matrix(snapshot)
    proto, port = parse_service(service) if service else (None, None)
    rows = who_can_reach(m, m.sgt(dst), proto, port)
    if fmt == "json":
        _out(rows)
        return
    for r in rows:
        typer.echo(f"{r['src']:<24} {r['permitted']}{'  [monitor]' if r['monitor_mode'] else ''}  ({r['decided_by']})")


@app.command("blast-radius")
@_guard
def blast_radius_cmd(src: str, snapshot: SnapOpt = None, fmt: FormatOpt = "text") -> None:
    """If an endpoint in SRC is compromised, what can it reach?"""
    m = _matrix(snapshot)
    rows = blast_radius(m, m.sgt(src))
    if fmt == "json":
        _out(rows)
        return
    typer.echo(f"{src} can reach {len(rows)} group(s):")
    for r in rows:
        typer.echo(f"  {r['dst']:<24} {r['permitted']}{'  [monitor]' if r['monitor_mode'] else ''}")


@app.command()
@_guard
def intents(
    intents_file: Annotated[Path, typer.Argument(envvar="TSA_INTENTS")], snapshot: SnapOpt = None, fmt: FormatOpt = "text"
) -> None:
    """Verify Zero Trust intents. Exit code 1 if any intent fails."""
    m = _matrix(snapshot)
    results = check_intents(m, load_intents(intents_file))
    if fmt == "json":
        _out([r.to_dict() for r in results])
    else:
        for r in results:
            typer.secho(f"{'PASS' if r.passed else 'FAIL'}  {r.id}  {r.description}", fg="green" if r.passed else "red")
            for v in r.violations[:10]:
                typer.echo("      " + json.dumps(v))
    if any(not r.passed for r in results):
        raise typer.Exit(1)


@app.command("diff")
@_guard
def diff_cmd(
    before: Path,
    after: Path,
    fmt: Annotated[str, typer.Option("--format", "-f")] = "markdown",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    fail_on_exposure: Annotated[bool, typer.Option(help="Exit 1 if any access is newly permitted")] = False,
) -> None:
    """Effective-access diff between two snapshots (drift detection / change review)."""
    _check_format(fmt, ("markdown", "json"))
    d = diff(Matrix.load(before), Matrix.load(after))
    _out(diff_markdown(d) if fmt == "markdown" else d.to_dict(), output)
    if fail_on_exposure and d.exposure_increased:
        raise typer.Exit(1)


@app.command("simulate")
@_guard
def simulate_cmd(
    change_file: Annotated[Path, typer.Argument(help="YAML/JSON list of changes")],
    snapshot: SnapOpt = None,
    fmt: Annotated[str, typer.Option("--format", "-f")] = "markdown",
    save: Annotated[Path | None, typer.Option(help="Write the resulting matrix snapshot here")] = None,
) -> None:
    """Dry-run proposed changes: effective-access diff, new/resolved findings and score delta."""
    _check_format(fmt, ("markdown", "json"))
    m = _matrix(snapshot)
    data = yaml.safe_load(change_file.read_text(encoding="utf-8"))
    changes = data.get("changes", data) if isinstance(data, dict) else data
    proposed, d = simulate(m, changes)
    if save:
        proposed.save(save)
    _out(diff_markdown(d, "Simulated change") if fmt == "markdown" else d.to_dict())


@app.command()
@_guard
def matrix(snapshot: SnapOpt = None) -> None:
    """Print the effective access grid (Markdown)."""
    _out(matrix_grid(_matrix(snapshot)))


@app.command()
@_guard
def lint(sgacl_file: Annotated[Path, typer.Argument(help="File with SGACL ACE lines ('-' for stdin)")]) -> None:
    """Validate SGACL syntax and show what it permits and which lines are shadowed."""
    text = sys.stdin.read() if str(sgacl_file) == "-" else sgacl_file.read_text(encoding="utf-8")
    aces = parse_sgacl(text)
    bad = [a for a in aces if a.error]
    for a in aces:
        status = "ERROR " + (a.error or "") if a.error else a.space.describe()
        typer.echo(f"{a.line_no:>3}: {a.raw:<40} {status}")
        for w in a.warnings:
            typer.secho(f"     warning: {w}", fg="yellow")
    res = evaluate_aces([a for a in aces if not a.error])
    typer.echo(f"\npermits: {res.permitted.describe()}")
    typer.echo(f"unmatched (goes to catch-all): {res.unmatched.describe()}")
    if res.shadowed:
        typer.secho(f"shadowed lines: {[a.line_no for a, _ in res.shadowed]}", fg="yellow")
    if bad:
        raise typer.Exit(1)


@app.command()
@_guard
def serve(
    snapshot: SnapOpt = None,
    transport: Annotated[str, typer.Option("--transport", "-t", help="stdio | streamable-http")] = "stdio",
    host: Annotated[str, typer.Option(envvar="TSA_HOST", help="Non-loopback addresses require TSA_HTTP_TOKEN")] = "127.0.0.1",
    port: Annotated[int, typer.Option(envvar="TSA_PORT")] = 8000,
    enable_writes: Annotated[bool, typer.Option("--enable-writes", envvar="TSA_ENABLE_WRITES")] = False,
    intents_file: Annotated[Path | None, typer.Option("--intents", envvar="TSA_INTENTS")] = None,
    baseline: Annotated[Path | None, typer.Option("--baseline", envvar="TSA_BASELINE")] = None,
    baseline_dir: Annotated[Path | None, typer.Option("--baseline-dir", envvar="TSA_BASELINE_DIR")] = None,
) -> None:
    """Run the MCP server (stdio for desktop agents, streamable-http for shared/remote use)."""
    from .ise import FileBackend
    from .mcp_server import PolicyContext, build_server, run_server

    if transport not in ("stdio", "streamable-http"):
        raise ValueError("--transport must be stdio or streamable-http")
    backend = FileBackend(snapshot) if snapshot else IseBackend(IseSettings.from_env())
    ctx = PolicyContext(backend, float(os.environ.get("TSA_CACHE_SECONDS", "300")))
    server = build_server(
        ctx,
        enable_writes,
        str(intents_file) if intents_file else None,
        str(baseline) if baseline else None,
        str(baseline_dir) if baseline_dir else None,
    )
    run_server(server, transport, host, port)


if __name__ == "__main__":  # pragma: no cover
    app()
