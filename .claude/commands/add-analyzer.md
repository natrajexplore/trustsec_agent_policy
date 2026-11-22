---
description: Add a new policy analyzer (finding TSxxx) end-to-end, with tests and docs
argument-hint: "<what it should detect>"
---

New analyzer request: $ARGUMENTS

1. Ask **trustsec-expert** to confirm the detection logic is correct and not already covered by TS001-TS017, and to
   propose severity, title and remediation.
2. Take the next free ID (never reuse or renumber). Add it to `RULES` in `src/trustsec_agent/analyzers.py` and
   implement it in `analyze()`, emitting with `_f(...)` with a precise `detail`, `remediation` and location (`cell=` / `sgacl=`+`line=` / `sgt=`).
3. Tests in `tests/test_policy.py`: one positive case (a minimal hand-written matrix that triggers it) and one
   negative case (the compliant variant does not trigger it). Keep `test_analyzer_findings` passing.
4. Check that SARIF output includes the new rule id (`tests/test_policy.py::test_reports`).
5. Docs: add a row to `docs/rules.md` and the README findings table. Regenerate `examples/sample-report.md` with
   `tsagent analyze -s examples/demo-matrix.json -i examples/intents.yaml -o examples/sample-report.md`, then update
   any changed numbers quoted in README.
6. `/test`, CHANGELOG entry under Unreleased → Added.
