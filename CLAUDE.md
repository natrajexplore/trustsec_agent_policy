# CLAUDE.md: project memory for Claude Code

@AGENTS.md
@PROJECT.md

The imports above are the source of truth for commands, code map, semantic invariants and the project charter.
This file adds how Claude Code should work here and what was learned the hard way.

## How to work in this repo
1. **Semantics first.** Before changing `acl.py`, `evaluator.py`, `analyzers.py` or `intent.py`, read
   `docs/semantics.md` and the related tests, then use **plan mode**. State the expected before/after answer for a
   concrete flow (e.g. `IoT_Devices -> Production_Servers`: `all traffic` becomes `tcp/443 udp/123`).
2. **Prove it with the CLI.** After a semantic change, run `tsagent whatif` / `reach` / `analyze` on
   `examples/demo-matrix.json` and include the output in your summary.
3. **Use the procedures** in `.claude/commands/`:
   `/test` · `/security-review` · `/add-analyzer` · `/policy-review` · `/release-check` · `/code-exchange-check`.
4. **Delegate to subagents** in `.claude/agents/`:
   - `trustsec-expert`: ISE/TrustSec semantics questions, reviewing evaluator/analyzer changes, designing intents.
   - `security-reviewer`: ERS client, credentials, MCP write tools, input validation. Mandatory before a release.
   - `test-engineer`: hand-checkable tests, ERS mock extensions, MCP end-to-end tests.
   - `docs-writer`: README/docs/rules table/sample outputs.
5. **Finish properly.** Tests and ruff (check + format) pass. Docs, the README findings table and
   `examples/sample-report.md` are regenerated if output changed. CHANGELOG is updated.

## Gotchas already learned (do not rediscover)
- **MCP SDK 2.x:** `from mcp.server.mcpserver import MCPServer`. A plain exception inside a tool is hidden from the
  client ("Error executing tool X"). Only `ToolError` messages reach the model, so wrap tools with `@_friendly`.
- Tools must return **dicts**. A list return becomes one content block per item and breaks JSON parsing in clients.
- `Sgacl.aces` is a `cached_property`. Create a new `Sgacl` (as `apply_change` does) instead of mutating `content`
  if the parsed ACEs will be used afterwards.
- `Matrix.sgt()` resolves name (case-insensitive), then id, then decimal/hex tag value. The `ANY` group (65535) is
  excluded from `tag_sgts` and identifies the default cell.
- An empty space after `deny ip` means "matched". `Space.nothing()` vs `remaining`: watch which you are returning.
- Posture score uses diminishing penalties times segmentation ratio. Don't "fix" a low demo score: the sample
  matrix is intentionally bad (score 27, F).
- Score, finding counts and intent results in README/docs come from `examples/demo-matrix.json`. If analyzer output
  changes, update those numbers (they are checked by humans reviewing the Code Exchange submission).
- Async tests: `@pytest.mark.anyio` with an `anyio_backend` fixture returning `"asyncio"`. Run with `-p no:asyncio`.

## Memory hygiene
- Durable repo facts go here (gotchas) or in PROJECT.md (decisions, roadmap). Keep them current and delete stale lines.
- Personal notes go in `CLAUDE.local.md` (gitignored). **Never** store ISE hostnames, credentials, real SGT/SGACL
  names from a customer, or snapshots of production matrices in memory files or the repo.
- Record human decisions (e.g. "treat MONITOR default as high, not critical") as a dated line in PROJECT.md → Decision log.
