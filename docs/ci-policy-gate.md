# CI policy gate (policy-as-code)

Treat the TrustSec matrix like code: keep `trustsec-matrix.json` and `intents.yaml` in Git, change them through pull
requests, and let CI review each PR **by effect**.

## Workflow
1. A nightly job runs `tsagent fetch -o trustsec-matrix.json` and opens a PR if ISE changed (drift is visible as a diff).
2. Engineers propose changes by editing the snapshot (or by running `tsagent simulate change.yaml --save trustsec-matrix.json`).
3. On every PR, [examples/github-policy-gate.yml](../examples/github-policy-gate.yml):
   - runs `tsagent analyze --format sarif` and uploads it to **GitHub code scanning** (findings appear inline as alerts),
   - runs `tsagent diff base.json head.json` and posts the effective-access diff as a PR comment,
   - fails the check on `high`+ findings, failed intents, or newly permitted access to protected groups.
4. After merge, apply the change through mcp-guardrail-gateway (approval, verify, rollback) or in ISE.

## Exit codes
| Command | Exit 1 when |
|---|---|
| `tsagent analyze --fail-on <sev>` | any finding at/above `<sev>`, or any intent fails (`-i`) |
| `tsagent intents <file>` | any intent fails |
| `tsagent diff A B --fail-on-exposure` | any group pair gains access |
| `tsagent lint <file>` | any ACE is unparseable |

Exit 2 means a usage or connection error (unknown group, missing ISE credentials, bad snapshot).
