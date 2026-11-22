---
description: Produce a TrustSec policy review (posture, intents, top risks, validated fix plan) from a snapshot
argument-hint: "<snapshot.json> [intents.yaml]"
---

Inputs: $ARGUMENTS (default: `examples/demo-matrix.json examples/intents.yaml`).

1. `tsagent analyze -s <snapshot> -i <intents> -f json` and read the summary, findings and intent results.
2. Group findings by **root cause** (e.g. "permissive default policy" explains TS001, TS014, TS015 and the intent
   failures), not by rule id.
3. For the top three root causes, draft the smallest change set as a `changes:` YAML in `/tmp`, run
   `tsagent simulate <file> -s <snapshot>`, and keep only changes whose effective-access diff matches the intent with
   no unintended newly-permitted access.
4. Ask **trustsec-expert** to sanity-check the plan (staging via MONITOR first where traffic impact is uncertain).
5. Deliver: posture score and grade, intents pass/fail, root causes with evidence, the validated change plan (YAML)
   with score before/after, and rollout steps (MONITOR → review RBACL logs → ENABLED).
   Do not apply anything to ISE.
