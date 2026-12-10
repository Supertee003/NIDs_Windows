# PATCH-EVIDENCE-INDEX-001 — Evidence index integrity correction

**Date:** 2026-12-10
**PATCH-ID:** `PATCH-EVIDENCE-INDEX-001`
**FLOW-ID:** `TRUTH-001 / RELEASE-GATE-001`
**TARGET HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`
**FINAL HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc` (records-only working-tree patch; no source commit)

## Scope

This patch corrects one records-layer integrity defect discovered during the Phase 0–9 audit. The new Phase 2 file-sink evidence row pointed to a records artifact that was not present in the clean published tree, but lacked the required explicit artifact status. The evidence summary also still recorded 54 unresolved pointers while the actual count was 55.

No production source, ABI, authority boundary, service, driver, scheduled task, installed bundle, protected soak candidate, or host state was changed.

## Patch declaration

- **Target file:** `EVIDENCE_INDEX.json`
- **Target row:** `FOR-ROTATION-001-E2-20261210`
- **Change:** add `artifact_status: missing` and an `artifact_status_basis`; update `last_updated_at`; correct `unresolvable_artifact_pointer_count` from 54 to 55.
- **Contract impact:** evidence bookkeeping only; no runtime contract change.
- **ABI impact:** none.
- **Authority impact:** none; detection-only / observe-only remains unchanged.
- **State impact:** release truth can now distinguish a missing records artifact from an unlabeled pointer.
- **Test impact:** evidence-index and release-board validation rerun.
- **Evidence impact:** removes an invalid evidence-index state; does not promote any E2/E3 result to E5/E6/E7.

## Old flow → new flow

`new evidence row with unresolved pointer and no status → evidence validator failure`

`new evidence row with explicit missing status/basis and derived count 55 → SUMMARY_VALID`

## Verification

| Check | Result | Evidence level |
|---|---|---|
| `python tools/truth.py verify` | `TRUTH_VALID` | E1 bookkeeping |
| `python scripts/check_summary.py` | `SUMMARY_VALID` | E1 bookkeeping |
| `pytest tests/release/test_evidence_index_valid.py tests/security/test_evidence_index_integrity.py tests/release/test_release_board.py -q` | `39 passed` | E2 |
| `zig build test` | exit 0 | E2 source/component |
| `go test ./...` in `nose` | PASS | E2 source/component |
| `cargo test --release --lib` | `53 passed, 1 ignored` | E2 source/component |
| TypeScript typecheck + policy tests | `82 passed` | E2 advisory |
| WDK PowerShell parser checks | both scripts parsed | E1/static only |

## Invariant

Every unresolved evidence pointer must be explicitly classified as `historical` or `missing` with the required supporting field. Summary counts must be derived from the evidence entries and must match the recorded values. Historical or repository evidence must not be presented as Windows E5, E6, or E7 qualification.

## Rollback

Revert only the records change in `EVIDENCE_INDEX.json`. Do not restore stale counts or remove the artifact-status basis without replacing it with a valid current record.

## Remaining risks and blockers

- Phase 6 remains partial: current-source Windows load/unload, driver rundown, installed-bundle golden path, clean install, upgrade, rollback, uninstall, and browser workflow are not fully proven.
- Phase 7 remains open for a current-source owner-trusted signed candidate and fresh package verification.
- Phase 8 `soak_24h` remains open and must be the final qualification stage.
- Phase 9 remains post-release and cannot start as a completion gate.
- The existing working tree contains pre-existing user-owned changes and untracked audit artifacts; they were not reset or overwritten.

## Completion gate

**PASS — records-layer evidence-index integrity correction.** Project completion gate remains **OPEN**; release remains **NOT SHIPPABLE**.
