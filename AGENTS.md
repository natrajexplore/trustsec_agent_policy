# AGENTS.md: TrustSec Policy Agent

Instructions for AI coding agents (Claude Code, Codex, Copilot, Cursor, ...) working in this repository.
Humans should read [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md) first.

## What this repo is
An exact evaluator and analyzer for the Cisco ISE TrustSec egress matrix (SGTs, SGACLs, cells), exposed as the
`tsagent` CLI, a SARIF CI gate and an MCP server. People use its answers to make security decisions
("Guests cannot reach PCI"). **A wrong answer is a security bug.** Correctness of the semantics beats features.

## Setup
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
tsagent sample demo      # offline demo matrix + intents, no ISE needed
```
Python 3.11+. Runtime deps: `mcp>=2.3,<3` (MCP Python SDK **2.x**), `httpx2`, `pyyaml`, `typer`, `anyio`.

## Commands (run before declaring any task done)
| Purpose | Command |
|---|---|
| Tests (all) | `pytest -q -p no:asyncio` |
| One test | `pytest -q -p no:asyncio tests/test_policy.py::test_monitor_mode_passes_on_wire` |
| Lint / format | `ruff check src tests` · `ruff format src tests` |
| Build | `python -m build` |
| Smoke | `tsagent analyze -s examples/demo-matrix.json -i examples/intents.yaml --no-grid` |
| Regenerate sample report | `tsagent analyze -s examples/demo-matrix.json -i examples/intents.yaml -o examples/sample-report.md` |

Expected: all tests pass (≥ 50, ~1 s), ruff clean.

## Code map
| File | Responsibility |
|---|---|
| `acl.py` | ACE parser, port-range math, `Space` (traffic sets), first-match `evaluate_aces`, shadow detection |
| `models.py` | `Sgt`, `Sgacl`, `Cell`, `Matrix`, snapshot schema `trustsec-matrix/v1` |
| `evaluator.py` | ISE egress semantics: `reachability` (exact) and `evaluate_flow` (single flow + explanation) |
| `analyzers.py` | Findings TS001-TS017, posture score, who-can-reach, blast radius |
| `intent.py` | Zero Trust intents (`deny` / `allow_only` / `must_allow`) |
| `diff.py` | Effective-access diff, `apply_change`, `simulate` |
| `ise.py` | ERS client (paginated, retries, CSRF), `FileBackend`, `IseBackend` |
| `report.py` | Markdown, JSON, SARIF 2.1.0, matrix grid |
| `mcp_server.py` | MCPServer tools (read-only by default; writes only with `enable_writes`) |
| `cli.py` | `tsagent` |
| `sample.py` | Realistic brownfield demo matrix and intents (test fixture and docs source) |

## Semantic invariants: never break these
(Full spec: [docs/semantics.md](docs/semantics.md). Change the doc and tests together with the code.)
1. First match wins across a cell's SGACLs in configured order.
2. Order: cell SGACLs, then cell catch-all, then (`NONE` / no cell / DISABLED cell) the ANY→ANY default, then implicit deny.
3. MONITOR means permitted *on the wire* (`enforced_permitted = everything`). Intents, blast radius and who-can-reach use the wire view.
4. Approximations are **conservative**: they may over-report exposure but never under-report it. A source-qualified
   deny never counts as denying. Every approximation emits a TS011 warning.
5. Unparseable ACEs never silently match. They produce TS010 and are excluded from evaluation.
6. Finding IDs (TS001-TS017, TSI) are a public contract (SARIF fingerprints, CI suppressions). Never renumber or
   reuse an ID. Add new IDs at the end.
7. Snapshot schema `trustsec-matrix/v1` stays backward compatible. Breaking changes need `v2` plus a reader for `v1`.
8. MCP write tools exist only when `enable_writes=True`. They validate input (`update_sgacl` refuses unparseable
   content) and are designed to run behind mcp-guardrail-gateway.
9. ISE credentials come from the environment only. Never log them. TLS verification is on by default.

If a task requires changing an invariant, **stop and ask the human**.

## Coding conventions
- Type hints, `from __future__ import annotations`, line length 130.
- Every semantic change gets a focused test in `tests/test_acl.py` or `tests/test_policy.py`, with a hand-checkable
  expected value (e.g. `"tcp/443 udp/123"`), not a snapshot of whatever the code currently outputs.
- New analyzer: add it to `RULES` in `analyzers.py`, emit with `_f(...)`, add tests (positive and negative), add a row to
  `docs/rules.md` and the README table, and re-generate `examples/sample-report.md`.
- MCP tools return a `dict` (lists confuse clients: each item becomes a separate content block). Wrap tools with
  `@_friendly` so expected errors become `ToolError` messages (MCP 2.x hides other exception text).
- MCP SDK 2.x: `MCPServer`, `Client(server)` for in-process tests. HTTP via `httpx2`, mocked with `httpx2.MockTransport`
  (see `FakeErs` in `tests/test_ise_and_mcp.py`, which mimics ERS pagination, 401 and 503s).
- Async tests use `@pytest.mark.anyio` with an `anyio_backend` fixture returning `"asyncio"`.

## Boundaries
- ✅ Always: tests plus ruff, update docs, keep `examples/` outputs in sync with the code.
- ⚠️ Ask first: semantics changes (`acl.py`, `evaluator.py`), finding severities, the posture score formula, snapshot
  schema, dependencies, anything that writes to ISE.
- 🚫 Never: run write tools or `IseBackend.set_*` against a real ISE, commit real customer snapshots (they reveal
  segmentation design), read `.env`/keys, disable TLS by default, `git push` or publish without explicit instruction.

## Commits and PRs
Conventional commits. For semantics PRs, include before/after `tsagent whatif`/`reach` output for at least one case.
