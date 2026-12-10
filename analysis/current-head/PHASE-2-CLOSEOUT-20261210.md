# Phase 2 Forensic Integrity — Current-Head Closeout

**PATCH-ID:** `FOR-PRIVACY-001-20261210`
**FLOW-ID:** `FOR-001/002/003`
**TARGET HEAD:** `08f7b41612574c8b352a1f6b67302135aed3ca8b`
**FINAL SOURCE HEAD:** `fe3595cf3286f254e6abc57973f1b70b961c2566`
**Evidence date:** 2026-12-10

## Scope

This vertical slice followed a Block event's payload from analyzer capture to the producer-owned forensic artifact. The previous product path wrote raw payload bytes to `logs/payloads/*.bin`; the new path writes only a `payload_manifest_v1` JSON manifest containing `redacted=true`, SHA-256 and byte length. The raw payload is not persisted. The operator runbook now describes the actual sharing boundary.

The canonical forensic ring, hash chain, CRC verification, runtime-scoped identity, export metadata shape, replay mode, and detection-only authority were not changed. No service, driver, scheduled task, installed bundle, active soak candidate, or host state was touched.

## Patch transaction

| Item | Disposition |
|---|---|
| Source files | `src/forensic/forensic_log.zig`, `src/core/nids_analyze.zig` |
| Documentation | `docs/runbooks/RB-002-forensic-query.md` |
| Source commit | `36b9339` (`Close forensic payload privacy boundary`) |
| ABI impact | None; no wire layout or control protocol change |
| Authority impact | None; artifact is evidence metadata only, not enforcement |
| State impact | Block payload retention changes from raw bytes to redacted manifest |
| Rollback | Revert `36b9339`; do not restore any old artifact on the protected host |

## Verification

- `zig test src/forensic/forensic_log.zig`: **8/8 passed**.
- `zig build test`: **PASS**.
- `pytest tests/forensics tests/runtime/test_evidence_log_contract.py tests/contracts/test_operator_contract.py`: **51 passed**.
- `python tools/rebuild_truth.py`: **PASS**, source stamped `36b9339`.
- `python tools/truth.py verify`: **TRUTH_VALID**.
- Existing integrity tests continue to pin tamper refusal, chain verification, pagination, source-space mapping, replay separation, record readback, and operator contract behavior.

## Gate disposition

**PASS at repository evidence level E2/E3.** The integrity slice, product-path privacy boundary, and production diagnostic file-sink rotation branch now have current-source proof. The direct component tests cover size and age triggers, projected-size bounds, descending rename order, bounded generation retention, legacy oversized files, reopen failure, and recovery on the next write. The daemon installation route remains covered by its existing E2 test.

This disposition closes the Phase 2 repository rotation blocker. It does not promote the result to Windows E5, signed-package verification, service restart qualification, or release readiness. Phase 3 implementation remains governed by the project plan's dependency gate and must not be inferred from this repository proof alone.

## Remaining Phase 2 work

1. Keep the current-source E2/E3 proof linked to future Windows qualification and run the production sink on an authorized host only after the active soak boundary permits it.
2. Carry the exact source commit, binary digest, OS/build, and raw artifacts into the later E5 qualification record.

## Invariant

No forensic product path may persist raw packet payload bytes by default. Export/retrieval surfaces must remain metadata-only unless a separately authorized, versioned privacy contract exists. A passing hash-chain or ring-wrap test must not be promoted to on-disk rotation proof.

## Evidence level and blockers

- Integrity, malformed/tampered refusal, replay separation: E2/E3 repository proof.
- Privacy boundary: E2 source/unit proof.
- Windows file-sink runtime qualification: **NOT_PROVEN** (Phase 6 responsibility).
- Closed blocker: file-sink rotation test/harness, recorded in `analysis/current-head/PHASE-2-FILE-SINK-ROTATION-EVIDENCE-20261210.md`.
- Release remains NOT SHIPPABLE; this patch does not affect signing, E5, soak, or Phase 9 readiness.
