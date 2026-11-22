# Security Policy

## Supported versions
| Version | Supported |
|---|---|
| 1.x | yes |

## Reporting a vulnerability
Please **do not** open a public issue. Use GitHub's private vulnerability reporting
(*Security* tab, then *Report a vulnerability*) or contact the maintainer privately. Include affected version,
impact, and reproduction steps. You will get an acknowledgement within 5 working days and a fix or mitigation plan
within 30 days for confirmed issues.

## Operational guidance
- Run with least privilege: a dedicated ISE ERS account with read-only (ERS Operator) rights unless writes are explicitly needed.
- Keep credentials in environment variables or a secret manager, never in config files committed to Git.
- Verify TLS (`ISE_CA_BUNDLE`) in production. `http://` ISE hosts are refused because ERS uses Basic auth.
  `ISE_VERIFY_TLS=false` logs a warning; use it only in labs.
- ERS pagination links are followed only to the configured ISE origin, so credentials are never sent elsewhere.
- Serve MCP over stdio or on 127.0.0.1. Binding another address requires `TSA_HTTP_TOKEN` (bearer token, at least
  32 characters); put TLS and, for write tools, mcp-guardrail-gateway in front of it.
- Keep MCP write tools off (the default) unless a human approval step sits in front of them.
- Snapshots reveal your segmentation design: treat them as confidential and never commit customer snapshots.
