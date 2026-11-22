# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Security
- ERS client no longer follows `nextPage` links to another origin (it previously sent Basic-auth credentials to
  whatever host the link named). Pagination loops are detected and capped.
- `http://` ISE hosts are refused; the ISE password is excluded from `repr`; `Retry-After` is parsed safely and capped
  at 30 s; object ids are percent-encoded in URL paths; a missing CSRF token is an error.
- MCP streamable-http: binding a non-loopback address requires `TSA_HTTP_TOKEN` (bearer auth, constant-time check).
- `diff_against_baseline` only reads `.json` snapshots inside `TSA_BASELINE_DIR` (previously any path on the server).
- `ISE_HOST` containing credentials, a path or a non-https scheme is refused. ERS pagination paths with `..` are
  refused. A POST is not retried once it may have reached ISE.
- Custom baselines must be bare file names, checked before any filesystem access (a UNC path would otherwise open an
  SMB connection). Bearer auth also guards websocket scopes and accepts the scheme case-insensitively.
- MCP input limits (argument length, intents YAML size, intent count and group pairs, number of changes, SGACL size,
  SGACLs per cell). `simulate_change` returns a `policy_version` (content hash); the write tools take it as
  `expected_version` and refuse (`StalePolicyError`) if the policy changed since the reviewed preview, and warn when
  it is missing. The ISE backend also re-reads the target object before the PUT (best effort; ERS has no
  conditional writes). Write tools are annotated
  `destructiveHint: true`. `update_sgacl` and both backends refuse unparseable content and unknown SGACLs.

### Fixed
- Numeric protocols: `permit 6` / `17` / `1` are evaluated as TCP / UDP / ICMP (they were "other IP", which
  under-reported exposure). Protocol numbers above 255 are TS010.
- `deny icmp <type>` is no longer counted as denying all ICMP (narrowed denies never hide exposure).
- `deny gre` / `deny 50` (one other-IP protocol) is no longer counted as denying every other-IP protocol.
- Denies in IPV4-only or IPV6-only SGACLs are no longer counted as denying the other address family.
- Protocol `0` is read conservatively (permit = everything, deny = narrowed). Source-port qualifiers raise TS011.
- Port specs that match nothing (`lt 0`, `gt 65535`) are TS010 instead of silently matching nothing.
- Intents: `must_allow: [ip]` is exact; a single service string (`deny: tcp/22`) works; severity is validated;
  `ANY` is a wildcard.
- Effective-access diff includes groups added or removed between snapshots, so a new group's access trips
  `--fail-on-exposure`.
- `simulate`/`set_default` validates `default_rule`/`status`; `set_cell` rejects `ANY` on one side only.
- `who-can-reach --service ip` means any traffic.
- Snapshots with duplicate cells/SGTs/SGACLs, unknown status or catch-all values, or cells referencing unknown SGTs
  are rejected with a clear error.
- CLI: missing files, bad YAML and ISE errors exit 2 with one line instead of a traceback; output is UTF-8 on Windows
  and generated files use LF.

### Changed
- TS014 also fires when the default policy is only partly permissive (medium); it stays high when the default
  permits everything or the pair ends up permitting all traffic, and is low when only ICMP leaks. With a MONITOR
  default, everything the cell leaves unmatched is reported as leaking (high). Title: "Allow-list SGACL leaks through the default
  policy". Finding IDs are unchanged.
- Snapshot loading is stricter (duplicate cells/SGTs/SGACLs, case-insensitive duplicate names, unknown status or
  catch-all values, unknown SGT references). Snapshots that were silently ambiguous now fail with a clear error.
- `effective_access`, `what_if_flow` and intent results carry `caveats` (unparseable/approximated ACEs, missing
  SGACLs on the evaluated path). Reports show "pass (with caveats)".
- Intent services accept ranges (`tcp/8000-8080`) and whole protocols (`tcp`, `udp`).
- Matrix lookups are indexed: analysing a 150-group matrix takes about 0.8 s instead of 13.6 s.

## [1.0.0] - 2026-11-20
### Added
- First public release of TrustSec Policy Agent.
- AI-assisted development setup: AGENTS.md, CLAUDE.md, PROJECT.md, Claude Code subagents, slash-command procedures, least-privilege settings and guard hooks.
