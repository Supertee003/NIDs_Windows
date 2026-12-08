# PATCH-RELEASE-STATUS-TRUTH-001 — Separate repository source and soak candidate

**PATCH-ID:** RELEASE-STATUS-TRUTH-001
**FLOW-ID:** REPOSITORY-SOURCE-TO-RELEASE-BOARD-001
**TARGET HEAD:** records `0b1411cdb5d330c64b3b140bfdbb90bce8062ad4`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`
**TARGET FILES:** `release/release-status.json`, `docs/SCOPE.md`, `docs/PROJECT-COMPLETION-PLAN.md`, `tests/release/test_vr_truth.py`, `EVIDENCE_INDEX.json`, truth inventory/report artifacts
**TARGET SYMBOLS:** release status `current_build_source`, active soak identity and repo disposition; SCOPE status table
**IN-SCOPE:** Resolve stale source labels while preserving immutable release identity and all gate verdicts.
**OUT-OF-SCOPE:** Gate recalculation, signature operation, host access, soak edits/finalization, thresholds or runtime code.

## Contract impact

No runtime contract changed. Release status now distinguishes the repository build source `f42a536` from the deployed soak candidate `a03cc3f` and states that the armed soak does not qualify the newer source.

## ABI / authority / state impact

- ABI impact: none.
- Authority impact: none; this is provenance/status metadata.
- State impact: no runtime or host state changed. The immutable published `v1.1` release board remains unchanged; historical source timeline and c01e809 board details are retained.
- Test impact: added a guard that compares release status to `tools/truth.py git_source()` and pins the separate active soak source.
- Evidence impact: focused E2 metadata regression only; no release gate promoted or qualified.

## Flow change

**Old:** `release-status.json` labeled 87a038b and `SCOPE.md` labeled aa3b7b0 as the current source; the repository is at f42a536 and the active soak is on a03cc3f.

**New:** repository source is f42a536; the armed window is explicitly tied to a03cc3f; current repository release is NOT SHIPPABLE with signature/soak OPEN and current-head Windows E5 NOT_PROVEN.

## Invariant

Every release/status statement names the artifact it applies to; historical or deployed proof is never silently attributed to the current repository source.

## Verification

- `python -m pytest tests/release/test_vr_truth.py tests/release/test_evidence_index_valid.py --basetemp <fresh-temp> -q`: **15 passed** after truth rebuild.
- `python scripts/doc_checker.py`: **0 FAIL / 0 WARN / 23 checks**.
- `python tools/truth.py verify`: **TRUTH_VALID** at records HEAD `0b1411c`; build source `f42a536`.
- `python scripts/check_summary.py --write`: **SUMMARY_VALID**; evidence pointers/counts consistent with current tracked tree before adding this report (recompute after staging).
- No Windows/host/soak operation.
- Evidence level: **E2** metadata regression only. An initial failing run exposed the stale component stamps; after fixing the truth rebuilder and re-running it, the manifest pin passed.

## Rollback

Revert this records-only status transaction as a unit. No gate verdict, signature, host or soak state changes.

## Remaining risk / blockers

The repository source has not been signed or Windows-qualified. The active soak belongs to a03cc3f only. Phase 1 census is still open; final soak remains the last release phase.

## Completion gate

PASS for provenance label reconciliation only; release remains NOT SHIPPABLE.
