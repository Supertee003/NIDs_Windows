# AGENTS-TRUTH-001 — Reconcile the build-source header

**PATCH-ID:** `AGENTS-TRUTH-001`
**FLOW-ID:** `TRUTH-CONTEXT-003` (records governance; no runtime behavior)
**Target HEAD:** `e07aff8a99917585632600868b795f1f53e1e59a`
**Build source:** `6950fbe07a27979c4cfb9fd1345e5cafacf72dd6`

## Patch transaction

- **Files/symbols:** `AGENTS.md` BUILD SOURCE HEAD status line; `tests/security/test_map006_runtime_truth.py` source-header consistency regression; this evidence report; `EVIDENCE_INDEX.json`.
- **In scope:** make current-facing agent instructions agree with the verifier-confirmed source/build commit and current release/soak disposition.
- **Out of scope:** runtime/build source, machine-map semantics, soak/T20 records, release-gate thresholds, deployment.
- **Contract/ABI/authority/state impact:** none.
- **Test impact:** pin AGENTS build source against `SYSTEM_MAP`, `FLOW_MAP`, `AUTHORITY_MAP`, `CONTRACT_MAP`, and `EVIDENCE_INDEX`; run MAP-006 and runtime authority-label tests.
- **Evidence impact:** records-only E2 documentation consistency check.

## Before → after

`AGENTS.md` named build source `f42a536`, while `python tools/truth.py verify` and all machine maps named `6950fbe`. The header now identifies `6950fbe`, says Phase 1 remains open, keeps release `NOT SHIPPABLE`, and distinguishes active deployed soak candidate `a03cc3f` from repository source.

**Invariant:** records-only HEAD does not replace build source; the source identifier in current agent instructions equals the machine-map source identifier; the deployed soak remains bound to its original artifact.

## Verification

- `python -m pytest -q tests/security/test_map006_runtime_truth.py tests/release/test_runtime_authority_labels.py` — PASS, 19 passed.
- `python tools/truth.py verify` — PASS after records commit/rebaseline.
- No build, ABI, runtime, host, service, or soak operation was performed.

## Rollback and remaining risk

Revert this records-only commit as a unit if the current source identity is intentionally re-anchored; regenerate the agent header and rerun its regression in that case. No product runtime risk is introduced. The Phase 1 component census remains open.

**Completion gate:** source identity contradiction #60 closed at E2; Phase 1 is not complete.
