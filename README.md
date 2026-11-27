# TrustSec Policy Agent

**Effective-access analysis, Zero Trust intent verification, what-if simulation and drift detection for the Cisco ISE
TrustSec (SGT/SGACL) egress matrix, as a CLI, a CI policy gate (SARIF) and an MCP server for AI agents.**

[![CI](https://github.com/natrajexplore/trustsec_agent_policy/actions/workflows/ci.yml/badge.svg)](https://github.com/natrajexplore/trustsec_agent_policy/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![Cisco ISE](https://img.shields.io/badge/Cisco%20ISE-ERS%20API-049fd9)
![MCP](https://img.shields.io/badge/MCP-2.x-purple)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-orange)
![Ruff](https://img.shields.io/badge/lint-ruff-261230)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

A TrustSec matrix with 20 groups has 400 cells. Each cell has ordered SGACLs, a catch-all rule, a monitor/enabled state,
and a fall-through to the ANY→ANY default. Nobody can hold that in their head, and an LLM guessing over raw ERS JSON
gets it wrong. This project computes the answer **exactly**:

- **"Can Contractors reach PCI_Servers on tcp/1433?"** → `DENY` by `deny ip log` (line 3) in SGACL `Web_Only` of cell
  Contractors→PCI_Servers.
- **"What can IoT_Devices actually send to Production_Servers?"** → *all traffic*. The IoT_Mgmt SGACL has no final
  deny, its catch-all is `NONE`, and the default policy is `PERMIT_IP`, so everything leaks through.
- **"Is Developers → Production_Servers on SSH blocked?"** → the policy says `DENY`, but the cell is in **MONITOR** mode,
  so on the wire the flow **passes**. The tool reports both.
- **"If a Quarantined endpoint is compromised, what's the blast radius?"** → 14 other groups (it is only meant to reach remediation).
- **"Does this change open anything new?"** → swapping Contractors→PCI_Servers to `PCI_Allowed` newly permits `tcp/1433`
  (and drops `tcp/80`). The tool flags it before anyone applies it.

**Contents:** [Use case](#use-case) · [What you get](#what-you-get) · [How it works](#how-the-evaluation-works) ·
[Installation](#installation) · [Quick start](#quick-start) · [Intents](#zero-trust-intents-as-code) ·
[MCP server](#mcp-server-for-ai-agents) · [Safe changes](#safe-changes-with-ai-agents) ·
[CI gate](#ci-policy-gate-policy-as-code) · [Security model](#security-model) · [Configuration](#configuration-reference) ·
[Findings](#findings-reference) · [Testing](#how-to-test-the-software) · [FAQ](#faq) ·
[Limitations](#known-issues-and-limitations) · [Roadmap](#roadmap)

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
   segmented on the wire, and 17 analyzers (TS001-TS017): permissive default policy, allow-list SGACLs leaking through
   the default, shadowed or contradictory ACEs, `permit ip` mid-list, MONITOR cells, DISABLED cells, unused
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

| Persona | Typical question | Command / tool |
|---|---|---|
| ISE / TrustSec consultant | "How segmented is this customer really, and what do I fix first?" | `tsagent analyze` |
| Security architect | "Prove Guests can never reach PCI, on every change." | `tsagent intents`, CI gate |
| Change reviewer / CAB | "What does this change actually open?" | `tsagent simulate`, `tsagent diff` |
| NOC / SOC (with an AI agent) | "Why is this flow blocked, and what would fix it?" | MCP `what_if_flow`, `simulate_change` |
| DevSecOps | "Fail the PR if the matrix gets worse." | `--format sarif --fail-on high`, `--fail-on-exposure` |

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

## What you get

An excerpt of the report for the bundled demo matrix (a deliberately insecure brownfield deployment). The full report,
including every finding and the effective-access grid, is in [examples/sample-report.md](examples/sample-report.md).

> **Zero Trust posture: 27/100 (grade F)**
> - Group pairs segmented on the wire: **11 / 256** (4%)
> - Objects: 16 SGTs, 13 SGACLs, 17 matrix cells
> - Findings: 🟥 critical 1, 🟧 high 7, 🟨 medium 3, 🟦 low 4, ⬜ info 2
>
> **Zero Trust intents: 1/6 passing**
>
> | Intent | Result | Violations |
> |---|---|---|
> | **ZT-01** Guests and BYOD must never reach the cardholder data environment | ❌ FAIL | Guests→PCI_Servers: all traffic; BYOD→PCI_Servers: all traffic |
> | **ZT-03** IoT may only use HTTPS and NTP towards production | ❌ FAIL | IoT_Devices→Production_Servers: tcp/0-442,444-65535 udp/0-122,124-65535 icmp other-ip |
> | **ZT-04** Employees must be able to authenticate against AD | ✅ pass | - |
>
> | Sev | Rule | Location |
> |---|---|---|
> | 🟥 critical | TS001 Default policy (ANY->ANY) permits all traffic | `cell:ANY -> ANY` |
> | 🟧 high | TS014 Allow-list SGACL leaks through the default policy | `cell:IoT_Devices -> Production_Servers` |
> | 🟧 high | TS015 Quarantined group can reach other groups | `sgt:Quarantined_Systems` |

And a change review (`tsagent simulate examples/fix.yaml`), judged by effect rather than by text:

> **Posture score:** 27 → 31 (+4)
>
> | Source → Destination | Newly permitted | Newly denied |
> |---|---|---|
> | Guests → PCI_Servers | nothing | all traffic |
> | IoT_Devices → Production_Servers | nothing | tcp/0-442,444-65535 udp/0-122,124-65535 icmp other-ip |
> | Point_of_Sale_Systems → PCI_Servers | nothing | tcp/0-442,444-65535 udp/any icmp other-ip |

Every report is also available as JSON (pipelines) and SARIF 2.1.0 (GitHub code scanning).

## How the evaluation works

The engine models each ACE as a *traffic space* (TCP and UDP destination port ranges, ICMP, other IP). It walks
SGACLs with first-match semantics, so it can compute **all** permitted traffic for a pair, not just test sample ports.
It then applies ISE egress semantics: cell SGACLs, then the cell catch-all (`PERMIT_IP` / `DENY_IP`), then on `NONE`
or no cell, the ANY→ANY default policy. DISABLED cells are ignored. MONITOR cells are evaluated for what they *would*
enforce and reported as passing everything on the wire. Modelling assumptions (source ports, ICMP types,
`match-all`, single other-IP protocols, IPv4/IPv6-only SGACLs) are deliberately conservative, so exposure is never
under-reported. See [docs/semantics.md](docs/semantics.md).

```text
for each (source SGT, destination SGT):
  cell enabled/monitor? ── yes ──> walk its SGACLs top-down (first match wins)
        │                              │ unmatched traffic
        │                              v
        │                        catch-all PERMIT_IP / DENY_IP ──> decided
        │                              │ NONE
        no / DISABLED                  v
        └───────────────────> ANY→ANY default policy (same walk) ──> catch-all, else implicit deny
  MONITOR anywhere on the path => "permitted on the wire" (logged, not dropped)
```

## Related Sandbox

- **Cisco ISE** sandbox on [DevNet Sandbox](https://developer.cisco.com/site/sandbox/). Enable ERS, set `ISE_HOST`,
  `ISE_USERNAME`, `ISE_PASSWORD` and run `tsagent fetch`. See [docs/ise-setup.md](docs/ise-setup.md) for the
  least-privilege ERS account (ERS Operator is enough for everything except write tools).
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

Or install straight from GitHub (for CI runners and jump hosts):

```bash
pip install "trustsec-policy-agent @ git+https://github.com/natrajexplore/trustsec_agent_policy@main"
```

Docker (runs as a non-root user):

```bash
docker build -t trustsec-policy-agent .
docker run --rm -v "$PWD:/work" trustsec-policy-agent analyze -s /work/demo-matrix.json          # CLI
docker run --rm -i -v "$PWD:/work" trustsec-policy-agent serve -s /work/demo-matrix.json         # MCP over stdio
docker run --rm -p 8000:8000 -e TSA_HTTP_TOKEN -v "$PWD:/work" trustsec-policy-agent \
  serve -t streamable-http --host 0.0.0.0 -s /work/demo-matrix.json                             # MCP over HTTP (token required)
```

## Quick start

```bash
tsagent sample demo && cd demo                           # demo-matrix.json + intents.yaml

tsagent whatif Guests PCI_Servers tcp/443 -s demo-matrix.json
# PERMIT  Guests(6) -> PCI_Servers(14) tcp/443
# PERMIT by the default policy (ANY->ANY): no ACE matched; catch-all PERMIT_IP

tsagent whatif Developers Production_Servers tcp/22 -s demo-matrix.json
# PERMIT  Developers(8) -> Production_Servers(11) tcp/22
# DENY by 'deny ip log' (line 3) in SGACL 'Web_Only' of cell Developers -> Production_Servers.
# The cell is in MONITOR mode, so this flow is only logged and actually passes.

tsagent reach Employees Domain_Controllers -s demo-matrix.json
# Employees -> Domain_Controllers: tcp/53,88,135,389,445,636,49152-65535 udp/53,88  (decided by cell)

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

`lint` catches mistakes before they reach ISE:

```text
  1: permit tcp dst eq 443                    tcp/443
  2: permit tcp dst range 400 500             tcp/400-500
  3: permit tcp dst eqq 22                    ERROR unknown port operator 'eqq'
  4: deny ip log                              all traffic

permits: tcp/400-500
unmatched (goes to catch-all): nothing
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

| Mode | Passes when | Typical use |
|---|---|---|
| `deny` | none of the listed services (or `any`) is permitted on the wire | "Guests never reach PCI" |
| `allow_only` | nothing beyond the listed services is permitted | "IoT only HTTPS + NTP to production" |
| `must_allow` | every port of every listed service is permitted | "Employees must reach AD" (availability) |

`from`/`to` take a group name, tag value, list or `*`. Services: `tcp/443`, `udp/53`, ranges (`tcp/8000-8100`),
whole protocols (`tcp`, `icmp`), names (`ssh`) or `any`. Checks use the on-the-wire view (MONITOR cells permit
everything). Failed intents appear in SARIF as rule `TSI`, with the intent's `severity` as the level.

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

Example questions an agent can answer exactly with these tools:

- *"Why can't the POS terminals reach the payment API on 8443?"* → `what_if_flow` quotes the deciding SGACL line.
- *"Which groups could reach our domain controllers on SMB?"* → `find_sources_reaching(dst, "tcp/445")`.
- *"Give me the three smallest fixes that raise our score, and prove they don't break AD logins."* → the
  `zero_trust_review` prompt chains `analyze_policy`, `simulate_change` and `check_zero_trust_intents`.

## Safe changes with AI agents

Analysis is read-only by default. When write tools are enabled, the agent proposes, a human approves, and the
change is applied only if the policy is still exactly what was reviewed:

```mermaid
sequenceDiagram
    participant A as AI agent
    participant T as TrustSec MCP server
    participant G as Human (via mcp-guardrail-gateway)
    participant I as Cisco ISE
    A->>T: simulate_change(changes)
    T-->>A: effective-access diff, new findings, score, policy_version
    A->>G: proposal + diff
    G-->>A: approved
    A->>T: update_matrix_cell(..., expected_version=policy_version)
    T->>I: re-read policy, compare version
    alt policy changed since the preview
        T-->>A: StalePolicyError, nothing written
    else unchanged
        T->>I: PUT egressmatrixcell
        T-->>A: applied + effective-access delta
    end
```

- `policy_version` is a content hash of the whole policy (SGTs, SGACL content, cells). If anyone edits ISE between
  the preview and the write, the write is refused; re-run the preview and approve the new diff.
- Write tools are annotated `destructiveHint`, validate SGACL syntax, refuse unknown SGACLs and `ANY → group` cells,
  and are never retried blindly.
- With [mcp-guardrail-gateway](https://github.com/natrajexplore/mcp-guardrail-gateway) and its
  [TrustSec policy](https://github.com/natrajexplore/mcp-guardrail-gateway/blob/main/examples/gateway-trustsec.yaml),
  matrix changes also need a human approval, `Permit_IP` attachments are refused, and every change is snapshotted,
  verified against ISE and rolled back automatically if ISE doesn't hold exactly what was approved.

## CI policy gate (policy-as-code)

Keep the matrix snapshot in Git and review pull requests by effect. A ready workflow is in
[examples/github-policy-gate.yml](examples/github-policy-gate.yml): it uploads SARIF to GitHub code scanning, fails on
`high`, and comments the effective-access diff. Details: [docs/ci-policy-gate.md](docs/ci-policy-gate.md).

```yaml
# the core of the gate
- run: pip install "trustsec-policy-agent @ git+https://github.com/natrajexplore/trustsec_agent_policy@main"
- run: tsagent analyze -s trustsec-matrix.json -i intents.yaml --format sarif -o trustsec.sarif --fail-on high
- run: tsagent diff baseline.json trustsec-matrix.json --fail-on-exposure   # block PRs that open new access
```

Findings carry stable IDs and fingerprints, so GitHub tracks them across commits and suppressions keep working.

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
| Supply chain | 5 runtime dependencies, non-root container, CI on Python 3.11-3.13 with lint, tests, package and Docker build |

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Configuration reference

| Variable | Used by | Purpose |
|---|---|---|
| `ISE_HOST`, `ISE_USERNAME`, `ISE_PASSWORD` | CLI, MCP | Live ISE (ERS) access. Use a read-only ERS Operator account |
| `ISE_CA_BUNDLE` / `ISE_VERIFY_TLS` | CLI, MCP | Custom CA bundle / disable verification (labs only, logs a warning) |
| `ISE_ERS_PORT`, `ISE_CSRF` | CLI, MCP | Non-default ERS port (e.g. `9060`); CSRF token handling if enabled on ISE |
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

Rationale and remediation for each: [docs/rules.md](docs/rules.md). The posture score is
`100 × 100/(100 + penalty) × (0.5 + 0.5 × segmented pairs / all pairs)`, so it only rises with real segmentation
and can't be gamed by deleting unused SGACLs.

## How to test the software

```bash
pip install -e ".[dev]"
pytest -q          # 92 tests: parser, range math, evaluator semantics, analyzers, intents, diff/simulate,
                   # paginated ERS client against a mock ISE (retries, 401, origin checks, writes),
                   # MCP server end-to-end (limits, baseline restriction, bearer auth, stale writes), CLI
ruff check src tests && ruff format --check src tests
tsagent analyze -s examples/demo-matrix.json -i examples/intents.yaml --no-grid   # smoke test
```

The demo matrix is deliberately insecure, so the smoke test should report score 27 (grade F), 17 findings and
1 of 6 intents passing. [examples/sample-report.md](examples/sample-report.md) is the full report.
Lookups are indexed: a 150-group matrix with about 6,600 cells analyses in under a second.

## FAQ

**Does it change anything on ISE?** Not unless you ask it to. The CLI and the MCP server are read-only by default. Write
tools exist only with `--enable-writes`, and are meant to run behind a human-approval gateway.

**What ISE access does it need?** An ERS account in the **ERS Operator** group (read-only) for analysis, intents, CI and
drift. **ERS Admin** only for write tools. ERS must be enabled on the PAN. See [docs/ise-setup.md](docs/ise-setup.md).

**Can I use it without network access to ISE?** Yes. `tsagent fetch` once (or export from a jump host), then everything
runs offline against the snapshot JSON, including in CI and in air-gapped review environments.

**How is this different from the matrix view in the ISE GUI?** The GUI shows what is *configured* per cell. This tool
computes what is *effective* per group pair: first match across SGACLs, catch-all, fall-through to the default, monitor
mode, over every port. It then verifies intents and diffs changes by effect.

**How does it treat MONITOR mode?** Monitor mode logs instead of dropping, so a MONITOR cell (or default) is reported as
*permitting everything on the wire*, while `what_if_flow` also tells you what it *would* enforce.

**What if my SGACLs use syntax it doesn't know?** The ACE is reported as TS010 and excluded, and every answer that
depends on it carries a caveat (*pass (with caveats)*). Nothing unknown is ever silently treated as matching.

**Are snapshots sensitive?** Yes. They reveal your segmentation design. Keep them in a private repo, and never attach
a production snapshot to a public issue. Redact names first.

## Known issues and limitations

- Models the default TrustSec matrix. ISE multiple-matrix and per-VN policies are not modelled yet.
- IPv4-only and IPv6-only SGACLs are handled conservatively (their denies are not counted as denying the other
  address family), but the analysis does not report IPv4 and IPv6 reachability separately.
- Source-port, ICMP-type, `match-all`, single other-IP protocol and IPv4/IPv6-only constructs are approximated
  conservatively (see docs/semantics.md); each one raises TS011 and a caveat.
- Unparseable ACEs are excluded from evaluation and flagged (TS010 plus `caveats` on dependent answers). If a device
  accepts syntax the parser doesn't know, verify those verdicts on the device.
- Reads via ERS. Very large deployments (thousands of cells) fetch in parallel, at 8 requests at a time by default.
- ERS has no conditional writes, so the stale-write check narrows but cannot fully close the window for a concurrent
  edit made in the same second.
- Validated against a mock ERS API and in a lab behind mcp-guardrail-gateway. Validation against the DevNet ISE
  sandbox is on the roadmap.

## Roadmap

| Priority | Item |
|---|---|
| Next | Validate `tsagent fetch` + `analyze` against the DevNet ISE sandbox; tag v1.1.0; publish on Cisco DevNet Code Exchange |
| Soon | Multi-matrix (`matrixId`) support; separate IPv4/IPv6 reachability |
| Soon | Intent template library (PCI DSS segmentation, IoT, quarantine, OT) |
| Later | pxGrid context ("which endpoints are in this SGT now"); SXP/IP-SGT awareness |
| Later | HTML report; NetBox/ServiceNow drift reporter |

## Project layout

```text
src/trustsec_agent/
  acl.py          SGACL parser, port-range math, traffic spaces, first-match evaluation
  models.py       SGT / SGACL / Cell / Matrix, snapshot schema trustsec-matrix/v1, policy_version
  evaluator.py    ISE egress semantics: reachability (exact) and single-flow verdicts with caveats
  analyzers.py    Findings TS001-TS017, posture score, who-can-reach, blast radius
  intent.py       Zero Trust intents (deny / allow_only / must_allow)
  diff.py         Effective-access diff, what-if simulation
  ise.py          ERS client (paginated, retried, origin-checked) and file/ISE backends
  report.py       Markdown, JSON, SARIF 2.1.0, matrix grid
  mcp_server.py   MCP tools and prompts, HTTP transport security
  cli.py          tsagent
docs/             semantics, rules, MCP tools, ISE setup, CI gate
examples/         demo matrix, intents, fix plan, sample reports, GitHub workflow
tests/            92 hand-checkable tests (pytest)
```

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
secrets into files and block starting MCP write tools (`tsagent serve --enable-writes`, `TSA_ENABLE_WRITES=true`):
those stay human actions. Put personal overrides in `.claude/settings.local.json` and notes in `CLAUDE.local.md`.
Both are gitignored.

## Getting help

Open a [GitHub issue](https://github.com/natrajexplore/trustsec_agent_policy/issues). Include the version and, where
possible, a **redacted** snapshot (`tsagent fetch`) that reproduces the problem. Security issues: follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.

## Getting involved

See [CONTRIBUTING.md](CONTRIBUTING.md). Wanted: multi-matrix support, pxGrid session context ("who is in this SGT right
now"), SXP/IP-SGT mapping awareness, intent templates for common compliance frameworks, and a NetBox/ServiceNow drift
reporter. Good first issues: new well-known port names, more `lint` hints, and additional sample matrices.

## Credits

Author: **Nataraj Angappan**, Network Security Engineer (Cisco ISE · TrustSec · Zero Trust).
[LinkedIn](https://www.linkedin.com/in/nataraj-angappan-3a8614138) · [GitHub](https://github.com/natrajexplore).

Companion project: [mcp-guardrail-gateway](https://github.com/natrajexplore/mcp-guardrail-gateway) (human approval,
verification and rollback for AI agent tool calls).

## Licensing info

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
