# Phase 2 Forensic Integrity — Current-Head Closeout

**PATCH-ID:** `FOR-PRIVACY-001-20261210`
**FLOW-ID:** `FOR-001/002/003`
**TARGET HEAD:** `ef7a868c0e749e7aaf060bd6fc7a9b1180f1c52b`
**FINAL SOURCE HEAD:** `36b9339f8a27b00633543ff62ff0a67140c2c936`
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

**PARTIAL / NOT CLOSED.** The Phase 2 integrity slice and product-path privacy boundary now have current-source proof at E2/E3. The full Phase 2 exit gate remains open because the file-sink rotation branch is still not directly exercised by a test or current host artifact. The in-memory ring wrap and bounded retention are tested; they are not equivalent to proving on-disk rotation, reopen failure handling, and seven-file retention under the production sink.

This record therefore does not authorize Phase 3. Per the project plan, no later implementation phase is started until Phase 2's exit gate is explicitly closed.

## Remaining Phase 2 work

1. Add a safe deterministic file-sink rotation harness or equivalent component-level test covering size/age trigger, rename ordering, reopen failure, and retention cap.
2. Produce current-source evidence for the file-sink behavior without touching the protected active soak; a repository test is preferred before any future Phase 6 host run.
3. Re-run the Phase 2 suite and update this disposition only when the rotation invariant is actually proven.

## Invariant

No forensic product path may persist raw packet payload bytes by default. Export/retrieval surfaces must remain metadata-only unless a separately authorized, versioned privacy contract exists. A passing hash-chain or ring-wrap test must not be promoted to on-disk rotation proof.

## Evidence level and blockers

- Integrity, malformed/tampered refusal, replay separation: E2/E3 repository proof.
- Privacy boundary: E2 source/unit proof.
- Windows file-sink runtime qualification: **NOT_PROVEN** (Phase 6 responsibility).
- Open blocker for Phase 2: file-sink rotation test/harness.
- Release remains NOT SHIPPABLE; this patch does not affect signing, E5, soak, or Phase 9 readiness.
