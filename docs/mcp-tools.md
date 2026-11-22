# MCP tools

All read tools are annotated `readOnlyHint: true`. Group arguments accept an SGT name (case-insensitive), a decimal
tag (`14`) or hex (`0x000E`). Services accept `tcp/443`, `udp/53`, `icmp` or a well-known name (`ssh`, `https`, `snmp`, ...).
Invalid input returns `isError: true` with an actionable message (e.g. the list of known groups).

| Tool | Arguments | Returns |
|---|---|---|
| `refresh_policy` | – | Reloads from ISE/snapshot, returns the posture summary |
| `policy_summary` | – | Score, grade, segmentation ratio, finding counts |
| `list_groups` | – | `{groups: [{name, value, hex, inbound_cells, outbound_cells}]}` |
| `get_matrix_cell` | `src, dst` | `{cell: {exists, sgacls, default_rule, status, sgacl_content}, effective_access}`. A missing cell is reported as `exists:false, status: DISABLED`, which makes it a safe rollback target |
| `what_if_flow` | `src, dst, service` | `action`, `enforced_action`, deciding SGACL/ACE/line, explanation |
| `effective_access` | `src, dst` | Exact permitted traffic, on-the-wire view, deciding stage, notes |
| `find_sources_reaching` | `dst, service?` | Groups that can reach `dst` |
| `blast_radius_of_group` | `src` | Groups and services reachable from `src` |
| `analyze_policy` | `min_severity` | Summary + findings |
| `check_zero_trust_intents` | `intents_yaml?` | `{passed, total, results}`. Falls back to `TSA_INTENTS` |
| `simulate_change` | `changes[]` | Effective-access diff, cell/SGACL diff, new/resolved findings, score before/after, and `policy_version` (pass it to the write tools) |
| `diff_against_baseline` | `baseline_snapshot?` | Drift vs `TSA_BASELINE`. A custom `baseline_snapshot` must be a bare `.json` file name inside `TSA_BASELINE_DIR` (default: the directory of `TSA_BASELINE`); paths are refused before any filesystem access |
| `explain_sgacl` | `name` | ACEs with matched space, errors, shadowed lines, users |
| `update_matrix_cell` *(writes)* | `src, dst, sgacls[], default_rule, status, expected_version?` | Applies to ISE (or the snapshot), returns the access delta. With `expected_version` (the `policy_version` of the reviewed preview) it refuses to write if any part of the policy changed since; without it the result carries a `warning` |
| `update_sgacl` *(writes)* | `name, content, expected_version?` | Existing SGACLs only. Validates the syntax first, then applies; same `expected_version` check |

Write tools exist only with `--enable-writes` / `TSA_ENABLE_WRITES=true` and are annotated `destructiveHint: true`,
so clients ask before running them.

**Approve what you preview.** `policy_version` is a content hash of the whole policy (SGTs, SGACL content, cells).
Pass the version from the `simulate_change` that was reviewed as `expected_version`. The write is refused
(`StalePolicyError`) if anything changed in between, so the effective-access diff that was approved is the one that
is applied. ERS has no conditional PUT, so the backend also re-reads the target object just before writing; this
narrows, but cannot fully close, the window for a concurrent write.

`effective_access`, `what_if_flow` and intent results include `caveats`: SGACL lines on the evaluated path that are
unparseable (excluded) or approximated, and missing SGACLs. A non-empty list means "verify on the device".

## Transport security
- **stdio** (default) and **streamable-http on 127.0.0.1** (with the SDK's DNS-rebinding protection) need no token.
- Binding any other address requires `TSA_HTTP_TOKEN` (at least 32 characters, e.g. `openssl rand -hex 32`); the
  server refuses to start without it. Every HTTP request must send `Authorization: Bearer <token>`. A token, once set,
  is enforced on loopback too. Terminate TLS in front of the server (reverse proxy or mcp-guardrail-gateway).

## Input limits
Arguments are capped to keep a misbehaving (or prompt-injected) agent from exhausting the server: 256 characters per
name/service argument, 256 KB of intents YAML, 500 intents or 100,000 group pairs per check, 200 changes per
simulation, 64 KB / 1000 ACEs per SGACL, 64 SGACLs per cell. HTTP bearer auth also covers websocket scopes.

## Prompts
- `zero_trust_review`: summary, then findings by root cause, then intents, then the three smallest fixes, each
  validated with `simulate_change`. No changes are applied.
- `investigate_flow(src, dst, service)`: explains a decision, quotes the deciding line, flags monitor mode, and
  simulates any requested change.
