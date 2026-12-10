# Phase 2 file-sink rotation evidence

**PATCH-ID:** `FOR-ROTATION-001`
**FLOW-ID:** `FOR-001/002/003`
**SOURCE HEAD:** `fe3595cf3286f254e6abc57973f1b70b961c2566`
**Records HEAD at verification:** `fe3595cf3286f254e6abc57973f1b70b961c2566`
**Evidence date:** 2026-12-10

## Scope

This slice closes the direct file-sink rotation gap in the production `diagnostics.FileSink` used by `daemon.installDiagnosticFileSink`. The sink now has one rotation policy with byte, age, and generation limits. It shifts generations in descending order, drops the oldest generation before shifting, and reopens the active path after rotation.

Reopen is an injected function only in the component test. Production uses the normal file-create implementation. When reopen fails, the sink reports the error and remains closed. The next write retries the reopen path and resumes after the path is available.

All tests use temporary directories. No protected host, service, driver, active soak candidate, or tracked `logs/` path was touched.

## Verification

- `zig test src/core/diagnostics.zig`: **12/12 passed**.
- `zig build test`: **PASS**, explicit `ZIG_BUILD_TEST_EXIT=0`.
- `python -m pytest tests/forensics tests/runtime/test_evidence_log_contract.py tests/contracts/test_operator_contract.py --basetemp ...`: **51 passed**.
- `python tools/rebuild_truth.py`: **valid**, stamped source `fe3595c`.
- `python tools/truth.py verify`: **TRUTH_VALID**.

The focused Zig tests directly cover the age decision, projected-size rotation, descending rename order, oldest-generation removal, legacy oversized-file rotation, reopen failure, and recovery on the next write.

## Disposition

The Phase 2 file-sink rotation blocker is closed at repository component evidence level **E2**. The existing daemon install test provides the production route evidence at E2. This record does not claim Windows host qualification, service restart behavior, signed-package behavior, or E5.

## Invariant

Diagnostic persistence remains bounded by the configured generation count and size/age policy. A failed reopen is surfaced as a write error and does not permanently disable later recovery. The diagnostic projection remains separate from detection and enforcement authority.

## Rollback

Revert source commit `fe3595cf3286f254e6abc57973f1b70b961c2566`. Do not change the protected host or active soak candidate as part of rollback.

## Remaining blockers

Phase 2 repository proof is complete at E2/E3 as recorded by the closeout. Windows E5 qualification, signed release gates, and the final soak remain open in their owning phases.
