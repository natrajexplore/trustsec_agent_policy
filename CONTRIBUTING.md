# Contributing to TrustSec Policy Agent

Thanks for helping. Issues and pull requests are welcome.

## Reporting bugs and requesting features
- Search existing [issues](https://github.com/natrajexplore/trustsec_agent_policy/issues) first.
- For bugs include: version (`tsagent version`), Python version, steps to
  reproduce, expected vs actual behaviour, and redacted config/snapshot excerpts. **Never paste tokens, passwords or
  production device data.**
- Security problems: follow [SECURITY.md](SECURITY.md), not a public issue.

## Development setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
ruff check src tests && ruff format --check src tests
```

## Pull requests
1. Fork, create a branch from `main` (`feature/<short-name>` or `fix/<short-name>`).
2. Add or update tests for every behaviour change; keep the suite green and `ruff` clean.
3. Update README/docs and `CHANGELOG.md` (Unreleased section).
4. Keep PRs focused; describe the problem, the change and how you tested it.
5. By contributing you agree your contribution is licensed under the Apache License 2.0.

## Design principles
- **Never under-report exposure**: when the engine must approximate, it over-reports (a narrowed deny is not counted
  as denying; an unparseable ACE never silently matches) and says so with TS011/TS010 and `caveats`. A wrong answer
  is a security bug. See [docs/semantics.md](docs/semantics.md) and the invariants in [AGENTS.md](AGENTS.md).
- **Deterministic and explainable**: every verdict is traceable to a cell, an SGACL and an ACE line, and every
  semantic change comes with a hand-checkable test (e.g. `"tcp/443 udp/123"`), not a snapshot of current output.
- **No secrets in the repo or in output**: ISE credentials come from the environment only and never appear in logs,
  errors, snapshots or tool results. Never commit real customer snapshots; they reveal segmentation design.
- **Stable contracts**: finding IDs (TS001-TS017, TSI) and the `trustsec-matrix/v1` snapshot schema never change
  meaning; add new IDs at the end.
