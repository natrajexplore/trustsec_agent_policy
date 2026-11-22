# TrustSec Policy Agent

**Effective-access analysis, Zero Trust intent verification, what-if simulation and drift detection for the Cisco ISE
TrustSec (SGT/SGACL) egress matrix, as a CLI, a CI policy gate (SARIF) and an MCP server for AI agents.**

[![CI](https://github.com/natrajexplore/trustsec_agent_policy/actions/workflows/ci.yml/badge.svg)](https://github.com/natrajexplore/trustsec_agent_policy/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![MCP](https://img.shields.io/badge/MCP-2.x-purple)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

A TrustSec matrix with 20 groups has 400 cells. Each cell has ordered SGACLs, a catch-all rule, a monitor/enabled state,
and a fall-through to the ANY→ANY default. Nobody can hold that in their head, and an LLM guessing over raw ERS JSON
gets it wrong. This project computes the answer **exactly**:

- **"Can Contractors reach PCI_Servers on tcp/1433?"** → `DENY` by `deny ip log` (line 3) in SGACL `Web_Only` of cell
  Contractors→PCI_Servers.
- **"What can IoT_Devices actually send to Production_Servers?"** → *all traffic*. The IoT_Mgmt SGACL has no final
  deny, its catch-all is `NONE`, and the default policy is `PERMIT_IP`, so everything leaks through.
- **"If a Quarantined endpoint is compromised, what's the blast radius?"** → 14 other groups (it is only meant to reach remediation).
- **"Does this change open anything new?"** → swapping Contractors→PCI_Servers to `PCI_Allowed` newly permits `tcp/1433`
  (and drops `tcp/80`). The tool flags it before anyone applies it.

**Contents:** [Use case](#use-case) · [How it works](#how-the-evaluation-works) · [Installation](#installation) ·
[Quick start](#quick-start) · [Intents](#zero-trust-intents-as-code) · [MCP server](#mcp-server-for-ai-agents) ·
[CI gate](#ci-policy-gate-policy-as-code) · [Security model](#security-model) · [Configuration](#configuration-reference) ·
[Findings](#findings-reference) · [Testing](#how-to-test-the-software) · [Limitations](#known-issues-and-limitations)

### Why trust the answers?

| Property | How it is achieved |
|---|---|
| **Exact, not sampled** | Every ACE becomes a set of port ranges per protocol; first-match is computed over all 65,536 TCP and UDP ports, plus ICMP and other IP |
| **ISE-faithful order** | Cell SGACLs → cell catch-all → ANY→ANY default → implicit deny; DISABLED cells skipped; MONITOR = permitted on the wire |
| **Never under-reports** | Narrowed denies (source port, ICMP type, `established`, one other-IP protocol, IPv4/IPv6-only SGACLs) never count as denying; narrowed permits count as permitting; numeric protocols (`permit 6`) are evaluated as TCP/UDP/ICMP |
| **Honest about gaps** | Answers that depend on unparseable or approximated ACEs carry `caveats`, and intents show *pass (with caveats)* |
| **Auditable** | Every verdict names the deciding SGACL, line and ACE. The spec is [docs/semantics.md](docs/semantics.md), and 92 hand-checkable tests pin it |

## Use Case

**Microsegmentation you can prove.** Security architects, ISE consultants and NOC/SOC teams use it to:

1. **Assess** a brownfield matrix. You get a Zero Trust posture score (0-100), the share of group pairs actually
   segmented on the wire, and 17 analyzers (TS001-TS017): permissive default policy, allow-list SGACLs leaking into a
   permissive default, shadowed or contradictory ACEs, `permit ip` mid-list, MONITOR cells, DISABLED cells, unused
   SGACLs, dangling SGACL references, unparseable ACEs, cleartext protocols, quarantine escape, lateral movement.
2. **Prove intent.** Declare Zero Trust intents as code (`deny` / `allow_only` / `must_allow`) and verify them on every
   change: *"Guests and BYOD must never reach PCI"*, *"Quarantine may only reach remediation"*,
   *"Employees must reach AD on 88/389/53"*.
3. **Review changes by effect, not by text.** The diff and what-if simulation report *effective access* deltas
   (which group pairs gained or lost which ports), new and resolved findings, and the score delta.
4. **Gate CI.** `tsagent analyze --format sarif --fail-on high` turns the matrix in Git into GitHub code-scanning alerts.
5. **Ground AI agents.** The MCP server gives Claude, Copilot or any agent deterministic tools (`what_if_flow`,
   `effective_access`, `simulate_change`, ...) instead of letting it guess. Write tools exist but are off by default.
   Put them behind [mcp-guardrail-gateway](https://github.com/natrajexplore/mcp-guardrail-gateway) for human approval,
   verification and automatic rollback.

```mermaid
flowchart LR
    ISE[(Cisco ISE<br/>ERS API)] -- SGT · SGACL · egressmatrixcell --> M[Matrix model]
    SNAP[(Snapshot JSON<br/>in Git)] --> M
    M --> P[SGACL parser +<br/>traffic-space engine]
    P --> E[Exact evaluator<br/>first-match · catch-all · default · monitor]
    E --> A[17 analyzers +<br/>posture score]
    E --> I[Intent verifier]
    E --> D[Effective-access diff<br/>+ what-if simulator]
    A & I & D --> CLI[tsagent CLI]
    A & I & D --> SARIF[SARIF / JSON / Markdown<br/>CI gate]
    A & I & D --> MCP[MCP server<br/>15 tools · 2 prompts]
    MCP -. writes, off by default .-> GW[mcp-guardrail-gateway<br/>approval · verify · rollback]
```

## How the evaluation works

The engine models each ACE as a *traffic space* (TCP and UDP destination port ranges, ICMP, other IP). It walks
SGACLs with first-match semantics, so it can compute **all** permitted traffic for a pair, not just test sample ports.
It then applies ISE egress semantics: cell SGACLs, then the cell catch-all (`PERMIT_IP` / `DENY_IP`), then on `NONE`
or no cell, the ANY→ANY default policy. DISABLED cells are ignored. MONITOR cells are evaluated for what they *would*
enforce and reported as passing everything on the wire. Modelling assumptions (source ports, ICMP types,
`match-all`) are deliberately conservative, so exposure is never under-reported. See
[docs/semantics.md](docs/semantics.md).

## Related Sandbox

- **Cisco ISE** sandbox on [DevNet Sandbox](https://developer.cisco.com/site/sandbox/). Enable ERS, set `ISE_HOST`,
  `ISE_USERNAME`, `ISE_PASSWORD` and run `tsagent fetch`. See [docs/ise-setup.md](docs/ise-setup.md) for the
  least-privilege ERS account.
- ISE ERS API reference: [developer.cisco.com/docs/identity-services-engine](https://developer.cisco.com/docs/identity-services-engine/)
- No ISE? `tsagent sample` writes a realistic brownfield matrix (ISE default SGTs, 16 groups, 17 cells) to explore offline.

## Installation

Requires Python 3.11+.

```bash
git clone https://github.com/natrajexplore/trustsec_agent_policy.git
cd trustsec_agent_policy
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install .
tsagent version
```

Docker (runs as a non-root user): `docker build -t trustsec-policy-agent .`, then
`docker run --rm -v $PWD:/work trustsec-policy-agent analyze -s /work/demo-matrix.json`.

## Quick start

```bash
tsagent sample demo && cd demo                           # demo-matrix.json + intents.yaml

tsagent whatif Guests PCI_Servers tcp/443 -s demo-matrix.json
# PERMIT  Guests(6) -> PCI_Servers(14) tcp/443
# PERMIT by the default policy (ANY->ANY): no ACE matched; catch-all PERMIT_IP

tsagent reach IoT_Devices Production_Servers -s demo-matrix.json
tsagent who-can-reach PCI_Servers --service tcp/22 -s demo-matrix.json
tsagent blast-radius Quarantined_Systems -s demo-matrix.json
tsagent intents intents.yaml -s demo-matrix.json         # exit 1 if any intent fails
tsagent analyze -s demo-matrix.json -i intents.yaml -o report.md
```

Against live ISE:

```bash
export ISE_HOST=ise.example.com ISE_USERNAME=ers-reader ISE_PASSWORD='***'   # ISE_CA_BUNDLE=/path/ca.pem
tsagent fetch -o baseline.json        # snapshot for Git / drift detection
tsagent analyze --format sarif -o trustsec.sarif --fail-on high
```

What-if and review:

```yaml
# fix.yaml
changes:
  - {type: set_cell, src: Guests, dst: PCI_Servers, sgacls: [Deny_IP_Log], default_rule: DENY_IP}
  - {type: set_cell, src: IoT_Devices, dst: Production_Servers, sgacls: [IoT_Mgmt], default_rule: DENY_IP}
  - {type: set_sgacl, name: POS_Payments, content: "permit tcp dst eq 443\ndeny ip log"}
```

```bash
tsagent simulate fix.yaml -s demo-matrix.json --save proposed.json   # effective-access diff + score delta
tsagent diff baseline.json current.json --fail-on-exposure           # drift gate
tsagent lint my-sgacl.txt                                            # syntax, permitted traffic, shadowed lines
```

Every query command takes `-f json` for scripting. Output formats and exit codes:

| Command | Formats | Exit codes |
|---|---|---|
| `analyze` | `markdown` (default), `json`, `sarif` | `1` with `--fail-on <severity>` when a finding at/above it or a failed intent exists |
| `intents` | text, `json` | `1` if any intent fails |
| `diff` / `simulate` | `markdown`, `json` | `diff --fail-on-exposure`: `1` if any access is newly permitted (including by newly added groups) |
| `lint` | text | `1` if any ACE is unparseable |
| all | | `2` on invalid input, missing files or ISE errors (one-line message, no traceback) |

## Zero Trust intents as code

```yaml
intents:
  - id: PCI-01
    description: Guests and BYOD must never reach the cardholder data environment
    from: [Guests, BYOD]
    to: PCI_Servers
    deny: any
  - id: IOT-02
    description: IoT may only use HTTPS and NTP towards production
    from: IoT_Devices
    to: Production_Servers
    allow_only: [tcp/443, udp/123]
  - id: AD-01
    description: Employees must authenticate against AD
    from: Employees
    to: Domain_Controllers
    must_allow: [tcp/88, udp/88, tcp/389, udp/53]
  - id: MGMT-01
    description: Nobody may reach the management port range on production
    from: "*"
    to: Production_Servers
    deny: tcp/8000-8100
    severity: critical
```

`from`/`to` take a group name, tag value, list or `*`. Services: `tcp/443`, `udp/53`, ranges (`tcp/8000-8100`),
whole protocols (`tcp`, `icmp`), names (`ssh`) or `any`. Checks use the on-the-wire view (MONITOR cells permit
everything), and `must_allow` is exact over every port. Failed intents appear in SARIF as rule `TSI`.

## MCP server (for AI agents)

```bash
tsagent serve -s demo-matrix.json                          # stdio, read-only tools
tsagent serve -t streamable-http --port 8000               # live ISE over HTTP on 127.0.0.1

# shared/remote use: a bearer token is mandatory on any non-loopback address
export TSA_HTTP_TOKEN=$(openssl rand -hex 32)
tsagent serve -t streamable-http --host 0.0.0.0 --port 8000  # clients send "Authorization: Bearer <token>"
```

```jsonc
// Claude Desktop / VS Code MCP config
{
  "mcpServers": {
    "trustsec": {
      "command": "tsagent",
      "args": ["serve"],
      "env": { "ISE_HOST": "ise.example.com", "ISE_USERNAME": "ers-reader", "ISE_PASSWORD": "***",
               "TSA_INTENTS": "/path/intents.yaml" }
    }
  }
}
```

| Tool | Answers |
|---|---|
| `what_if_flow(src, dst, service)` | Permit/deny, deciding SGACL line, enforced vs monitor |
| `effective_access(src, dst)` | Exact permitted traffic over all ports and protocols |
| `get_matrix_cell(src, dst)` | Configured cell + SGACL content + effective access |
| `find_sources_reaching(dst, service?)` · `blast_radius_of_group(src)` | Who can reach X / what X can reach |
| `analyze_policy(min_severity)` · `policy_summary()` | Findings TS001-TS017, posture score |
| `check_zero_trust_intents(intents_yaml?)` | Intent verification |
| `simulate_change(changes)` | Effective-access diff, new/resolved findings, score delta, `policy_version` for the write |
| `diff_against_baseline(snapshot?)` | Drift since an approved baseline |
| `explain_sgacl(name)` · `list_groups()` · `refresh_policy()` | Parsing, inventory, reload |
| `update_matrix_cell` · `update_sgacl` | **Write tools, only with `--enable-writes`.** Use behind the guardrail gateway |

Prompts: `zero_trust_review`, `investigate_flow`. Tool reference: [docs/mcp-tools.md](docs/mcp-tools.md).

**Safe writes:** run the agent through [mcp-guardrail-gateway](https://github.com/natrajexplore/mcp-guardrail-gateway)
with its [TrustSec policy](https://github.com/natrajexplore/mcp-guardrail-gateway/blob/main/examples/gateway-trustsec.yaml).
Matrix changes then need a human approval, `Permit_IP` attachments are refused, and every change is snapshotted,
verified against ISE and rolled back automatically if ISE doesn't hold exactly what was approved.

## CI policy gate (policy-as-code)

Keep the matrix snapshot in Git and review pull requests by effect. A ready workflow is in
[examples/github-policy-gate.yml](examples/github-policy-gate.yml): it uploads SARIF to GitHub code scanning, fails on
`high`, and comments the effective-access diff. Details: [docs/ci-policy-gate.md](docs/ci-policy-gate.md).

## Security model

Answers from this tool drive security decisions, and the MCP server is driven by an LLM that may be prompt-injected.
The design assumes both.

| Area | Control |
|---|---|
| ISE credentials | Environment only (`ISE_*`), never logged or included in `repr`/errors. TLS verification on by default; `http://` and credentials inside `ISE_HOST` refused |
| ERS client | Pagination links followed only to the configured ISE origin and `/ers/config/`; loops capped; `Retry-After` capped at 30 s; ids URL-encoded; non-idempotent POSTs never blindly retried |
| MCP transport | stdio by default. HTTP binds 127.0.0.1 with DNS-rebinding protection; any other address requires a bearer token (≥32 chars, constant-time check) |
| MCP tools | Read-only by default. Write tools only with `--enable-writes`, annotated destructive, validate SGACL syntax, refuse unknown objects, refuse to write if the policy changed since the reviewed preview (`policy_version` / `expected_version`), and return the effective-access delta |
| Untrusted input | Size limits on every argument, intent work capped (500 intents, 100k group pairs), YAML parsed with `safe_load`, custom baselines restricted to bare file names in `TSA_BASELINE_DIR`, snapshots strictly validated |
| Change control | Writes are designed to run behind [mcp-guardrail-gateway](https://github.com/natrajexplore/mcp-guardrail-gateway): approval, snapshot, verify, rollback |
| Supply chain | 5 runtime dependencies, non-root container, CI on Python 3.11-3.13 with lint and tests |

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Configuration reference

| Variable | Used by | Purpose |
|---|---|---|
| `ISE_HOST`, `ISE_USERNAME`, `ISE_PASSWORD` | CLI, MCP | Live ISE (ERS) access. Use a read-only ERS Operator account |
| `ISE_CA_BUNDLE` / `ISE_VERIFY_TLS` | CLI, MCP | Custom CA bundle / disable verification (labs only, logs a warning) |
| `ISE_ERS_PORT`, `ISE_CSRF` | CLI, MCP | Non-default ERS port; CSRF token handling if enabled on ISE |
| `TSA_SNAPSHOT` | CLI, MCP | Use a snapshot file instead of live ISE |
| `TSA_INTENTS` | CLI, MCP | Default intents file |
| `TSA_BASELINE`, `TSA_BASELINE_DIR` | MCP | Approved baseline for drift detection, and the only directory custom baselines may come from |
| `TSA_ENABLE_WRITES` | MCP | `true` registers the write tools (off by default) |
| `TSA_TRANSPORT`, `TSA_HOST`, `TSA_PORT` | MCP | Transport (`stdio` / `streamable-http`) and bind address |
| `TSA_HTTP_TOKEN` | MCP | Bearer token for HTTP; mandatory on non-loopback addresses |
| `TSA_CACHE_SECONDS` | MCP | Matrix cache TTL (default 300) |

## Findings reference

| ID | Severity | Finding |
|---|---|---|
| TS001 | critical | Default policy (ANY→ANY) permits all traffic |
| TS002 | high | Cell effectively permits all traffic |
| TS003 | medium | Cell catch-all is PERMIT_IP (deny-list) |
| TS004 | medium/low | Shadowed ACE (contradictory / redundant) |
| TS005 | high | `permit ip` is not the last ACE |
| TS006 | medium | Cell in MONITOR mode |
| TS007 | low | DISABLED cell still carries policy |
| TS008 | low | Unused SGACL |
| TS009 | info | Group with no explicit policy |
| TS010 | high | Unparseable ACE |
| TS011 | info | Approximated qualifier |
| TS012 | medium | Cleartext/legacy protocol permitted |
| TS013 | high | Cell references a missing SGACL |
| TS014 | high / medium / low | Allow-list SGACL leaks through the default policy (high when the default or the resulting pair permits everything, low for ICMP only) |
| TS015 | high | Quarantined group can reach other groups |
| TS016 | low | Unrestricted intra-group (lateral) traffic |
| TS017 | high | Default policy in MONITOR mode |

Rationale and remediation for each: [docs/rules.md](docs/rules.md).

## How to test the software

```bash
pip install -e ".[dev]"
pytest -q          # 92 tests: parser, range math, evaluator semantics, analyzers, intents, diff/simulate,
                   # paginated ERS client against a mock ISE (retries, 401, origin checks, writes),
                   # MCP server end-to-end (limits, baseline restriction, bearer auth), CLI
ruff check src tests && ruff format --check src tests
tsagent analyze -s examples/demo-matrix.json -i examples/intents.yaml --no-grid   # smoke test
```

The demo matrix is deliberately insecure, so the smoke test should report score 27 (grade F), 17 findings and
1 of 6 intents passing. [examples/sample-report.md](examples/sample-report.md) is the full report.
Lookups are indexed: a 150-group matrix with about 6,600 cells analyses in under a second.

## Known issues and limitations

- Models the default TrustSec matrix. ISE multiple-matrix and per-VN policies are not modelled yet.
- IPv4/IPv6 SGACL `ipVersion` is not distinguished. The analysis is IP-agnostic.
- Source-port, ICMP-type, `match-all`, other-IP protocol and IPv4/IPv6-only constructs are approximated conservatively
  (see docs/semantics.md); each one raises TS011 and a caveat.
- Reads via ERS. Very large deployments (thousands of cells) fetch in parallel, at 8 requests at a time by default.
- Unparseable ACEs are excluded from evaluation and flagged (TS010 plus `caveats` on dependent answers). If a device
  accepts syntax the parser doesn't know, verify those verdicts on the device.
- Validated against a mock ERS API and in a lab behind mcp-guardrail-gateway. Validation against the DevNet ISE
  sandbox is on the roadmap.

## Developing with Claude Code

This repo is set up for AI-assisted development with [Claude Code](https://claude.com/claude-code). The same rules
apply to any coding agent via [AGENTS.md](AGENTS.md).

| File | Purpose |
|---|---|
| [AGENTS.md](AGENTS.md) | Vendor-neutral agent instructions: setup, commands, code map, **invariants**, boundaries |
| [CLAUDE.md](CLAUDE.md) | Claude Code project memory: imports AGENTS.md + PROJECT.md, workflow, lessons learned |
| [PROJECT.md](PROJECT.md) | Charter, scope, status, roadmap, Definition of Done, decision log |
| `.claude/agents/` | Subagents: `trustsec-expert` · `security-reviewer` · `test-engineer` · `docs-writer` |
| `.claude/commands/` | Procedures (slash commands), listed below |
| `.claude/settings.json` | Least-privilege permissions plus hooks (secret guard, dangerous-command guard, auto-format) |

```bash
cd trustsec_agent_policy && claude          # CLAUDE.md, subagents and commands load automatically
```

| Command | What it does |
|---|---|
| `/test [selector]` | Format, lint and run tests; fixes root causes, never weakens assertions |
| `/security-review [base]` | Independent review by the `security-reviewer` subagent, with an APPROVE/BLOCK verdict |
| `/add-analyzer <what>` | New finding TSxxx with tests, docs and regenerated sample report |
| `/policy-review <snapshot> [intents]` | Root-cause review plus a simulated, validated fix plan |
| `/release-check <version>` | Full pre-release checklist. Prints tag/push commands for a human |
| `/code-exchange-check` | Audit against Cisco Code Exchange submission requirements |

**Guardrails for the agent itself:** `.claude/settings.json` denies reading `.env`/keys, `curl`/`wget`, `rm -rf`, force
pushes and edits to LICENSE/NOTICE, and asks before commits, pushes, `pip install` and web access. Hooks block writing
secrets into files and block starting MCP write tools (`tsagent serve --enable-writes`, `TSA_ENABLE_WRITES=true`): those stay human actions. Put personal overrides in
`.claude/settings.local.json` and notes in `CLAUDE.local.md`. Both are gitignored.

## Getting help

Open a [GitHub issue](https://github.com/natrajexplore/trustsec_agent_policy/issues). Include the version and, where
possible, a redacted snapshot (`tsagent fetch`) that reproduces the problem.

## Getting involved

See [CONTRIBUTING.md](CONTRIBUTING.md). Wanted: multi-matrix support, pxGrid session context ("who is in this SGT right
now"), SXP/IP-SGT mapping awareness, and a NetBox/ServiceNow drift reporter.

## Credits

Author: **Nataraj Angappan**, Network Security Engineer (Cisco ISE · TrustSec · Zero Trust).
[LinkedIn](https://www.linkedin.com/in/nataraj-angappan-3a8614138) · [GitHub](https://github.com/natrajexplore).

## Licensing info

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
