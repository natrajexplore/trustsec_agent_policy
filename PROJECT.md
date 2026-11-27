# PROJECT.md: charter, status and decisions

## Mission
Make TrustSec microsegmentation **provable**: exact answers about who can reach what, Zero Trust intents verified on
every change, and AI agents grounded in deterministic policy evaluation instead of guesses.

## Users
| Persona | Needs |
|---|---|
| ISE / TrustSec consultant | Fast brownfield assessment with a defensible score and prioritized findings |
| Security architect | Intents as code: proof that "Guests never reach PCI" holds |
| Change reviewer / CAB | Effective-access diff ("what does this open?"), not a text diff |
| NOC/SOC with an AI agent | MCP tools that answer flow questions exactly and simulate fixes |
| DevSecOps | CI gate with SARIF in GitHub code scanning |

## Scope
**In:** ERS read of SGT/SGACL/egress cells, snapshot format, SGACL parser, exact first-match evaluator, 17 analyzers,
posture score, intents, effective-access diff, what-if simulation, Markdown/JSON/SARIF, MCP server (read by default,
optional writes), CLI.

**Out (non-goals, for now):** multiple matrices / per-VN policy, live session context (pxGrid), IP-SGT/SXP mapping,
pushing CoA to devices, a web UI.

## Architecture (one paragraph)
`ise.py` (or a snapshot) produces a `Matrix`. `acl.py` turns ACEs into `Space`s. `evaluator.py` applies ISE egress
order (cell, catch-all, default, implicit deny; monitor = wire-permit). `analyzers.py`, `intent.py` and `diff.py`
build on `reachability`. `report.py`, `cli.py` and `mcp_server.py` are thin presentation layers.
Semantics spec: [docs/semantics.md](docs/semantics.md).

## Status
- **v1.0.0 (2026-11-20).** Feature-complete for the first Code Exchange submission. 50 tests at release, 92 after the
  2026-11-21/22 hardening pass (parser, range math, evaluator, analyzers, intents, diff/simulate, ERS client vs mock incl.
  pagination/origin/retry/401/writes, MCP e2e incl. auth and limits, CLI).
  Validated live behind mcp-guardrail-gateway (approval, apply, verify, rollback).
- **Published (2026-11-22)** at github.com/natrajexplore/trustsec_agent_policy. CI green on Python 3.11/3.12/3.13,
  package build and Docker image build.
- **Code Exchange ready (2026-11-28).** `/code-exchange-check` passed; GitHub description and topics are set
  (`cisco`, `ise`, `mcp`, `microsegmentation`, `sarif`, `trustsec`, `zero-trust`).
- Not yet validated: against a real ISE (DevNet sandbox). Pending human steps: optional v1.1.0 tag, then the Code
  Exchange submission.

## Roadmap
| Priority | Item |
|---|---|
| P1 | Run `tsagent fetch` + analyze against the DevNet ISE sandbox. Fix any ERS field differences |
| P1 | Submit to Code Exchange alongside mcp-guardrail-gateway (published, CI green, description/topics set) |
| P2 | Multi-matrix (`matrixId`) support. IPv4/IPv6 `ipVersion` awareness |
| P2 | Intent templates library (PCI DSS segmentation, IoT, quarantine, OT) |
| P3 | pxGrid context ("which endpoints are in this SGT now"). SXP/IP-SGT awareness |
| P3 | HTML report. NetBox/ServiceNow drift reporter |

## Definition of Done (every change)
- [ ] Hand-checkable tests for any semantic change. `pytest -q -p no:asyncio` is green.
- [ ] `ruff check` and `ruff format --check` are clean.
- [ ] No semantic invariant (AGENTS.md) broken. The `trustsec-expert` subagent reviewed evaluator/analyzer changes.
- [ ] `docs/semantics.md`, `docs/rules.md`, the README tables and `examples/sample-report.md` are in sync.
- [ ] `CHANGELOG.md` updated.

## Release procedure
Run `/release-check`: green CI, version bump (`__init__.py` + `pyproject.toml`), CHANGELOG, `python -m build`,
clean-venv install, `tsagent` smoke on the sample, security review, tag. A human pushes.

## Code Exchange submission checklist
See `/code-exchange-check`. Topics: `cisco`, `ise`, `trustsec`, `zero-trust`, `mcp`, `sarif`, `microsegmentation`.

## Decision log
| Date | Decision | Why |
|---|---|---|
| 2026-11-20 | Model traffic as port-range spaces, not sample probes | Exact reachability; no missed ports |
| 2026-11-20 | Conservative approximations (src-qualified deny ≠ deny) | A security tool must not under-report exposure |
| 2026-11-20 | MONITOR = permitted on the wire | Monitor mode logs and does not drop |
| 2026-11-20 | Catch-all NONE falls through to default; no default means implicit deny | Matches ISE egress behaviour |
| 2026-11-20 | Finding IDs are a stable public contract | SARIF fingerprints and CI suppressions depend on them |
| 2026-11-20 | MCP writes off by default, intended behind mcp-guardrail-gateway | Separation of analysis from change control |
| 2026-11-20 | Posture score = diminishing penalty × segmentation ratio | Can't be gamed by cosmetic cleanup; rewards real segmentation |
| 2026-11-21 | Keep invariant 5 (unparseable ACEs excluded) and attach `caveats` to dependent answers | Devices may accept syntax the parser doesn't know; a pass must never be silently trusted |
| 2026-11-21 | Remote MCP over HTTP requires a bearer token (`TSA_HTTP_TOKEN`); loopback stays open | Unauthenticated policy read/write on the network is not acceptable |
| 2026-11-21 | TS014 partial leaks are medium; high when the default permits everything or the pair is left wide open; low for ICMP-only leaks | Avoid flooding "default permits ICMP" designs, without downgrading pairs that are fully open |
| 2026-11-22 | TS014 ICMP-only leaks are low; a MONITOR default rates TS014 high (approved by the maintainer when asking to finish the pending items) | ICMP via the default is a common, low-risk design; a MONITOR default drops nothing |
| 2026-11-22 | Writes take `expected_version` (content hash from `simulate_change`) and refuse stale writes | The approved effective-access diff must be what is applied |
