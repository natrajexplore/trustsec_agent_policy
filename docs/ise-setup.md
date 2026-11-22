# Connecting to Cisco ISE

## 1. Enable ERS
*Administration → System → Settings → API Settings → API Service Settings*: enable **ERS (Read/Write)** on the
Primary Administration Node (Read-Only is enough for analysis).

## 2. Create a least-privilege account
*Administration → System → Admin Access → Administrators → Admin Users*

| Use | Admin group |
|---|---|
| Analysis, MCP read tools, CI gate, drift | **ERS Operator** (read-only ERS) |
| MCP write tools (`--enable-writes`) | **ERS Admin**. Use only behind mcp-guardrail-gateway |

Use a dedicated service account per environment and rotate its password.

## 3. Environment

| Variable | Required | Meaning |
|---|---|---|
| `ISE_HOST` | yes | PAN FQDN or IP (`https://` optional) |
| `ISE_USERNAME` / `ISE_PASSWORD` | yes | ERS account |
| `ISE_CA_BUNDLE` | recommended | PEM bundle to verify the ISE certificate |
| `ISE_VERIFY_TLS` | no | `false` disables verification (labs only) |
| `ISE_ERS_PORT` | no | Set `9060` for older deployments without the 443 API gateway |
| `ISE_CSRF` | no | `true` if ERS CSRF protection is enabled |
| `TSA_SNAPSHOT` | no | Use a snapshot file instead of live ISE |
| `TSA_INTENTS` / `TSA_BASELINE` | no | Defaults for the MCP intent and drift tools |
| `TSA_CACHE_SECONDS` | no | MCP server matrix cache (default 300; 0 = always live) |

## 4. Verify

```bash
tsagent fetch -o baseline.json
# example output: saved 18 SGTs, 25 SGACLs, 61 cells to baseline.json
```

ERS calls used: `GET /ers/config/sgt`, `/sgacl`, `/egressmatrixcell` (list + per-id, paginated, 8 in parallel, retried
on 429/5xx with backoff). Writes: `PUT /ers/config/egressmatrixcell/{id}`, `POST /ers/config/egressmatrixcell`,
`PUT /ers/config/sgacl/{id}`.
