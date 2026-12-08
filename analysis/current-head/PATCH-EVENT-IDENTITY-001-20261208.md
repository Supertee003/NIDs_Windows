# PATCH-EVENT-IDENTITY-001 — Runtime event identity vertical slice

**PATCH-ID:** EVENT-IDENTITY-001-20261208
**FLOW-ID:** acquisition-to-runtime-id-to-evidence-to-operator-lookup
**TARGET HEAD:** records `291a8e25e357d9ecdba9a360e3ba6c9c01ca3a0e`; build source `a03cc3f8f059537f259283471452b2fa59eecd34`
**TARGET FILES:** `src/contract/event.zig`, `src/contract/canonical_event.zig`, `src/core/runtime_identity.zig`, `src/daemon.zig`, `src/pipeline/event_queue.zig`, `src/pipeline/event_processor.zig`, `src/forensic/alert_log.zig`, `src/forensic/forensic_log.zig`, `tools/aegisctl/fp_feedback.py`, `tools/aegisctl.py`, `tools/aegisctl/web_dashboard/app.py`, `aegis_dashboard/src/main.rs`, `mouth/windows_sec_monitor.rs`, identity contract docs and focused tests.
**TARGET SYMBOLS:** `event.nextEventId`, `canonical.create`, `pushEventFull`, `pushDecodedFrameDetailed`, `alertAppend`, `evidenceLog`, `formatAlertLine`, `formatLogLine`, FP feedback lookup and CLI/dashboard feed projection.
**IN-SCOPE:** Apply ADR-0016 end to end: one Zig runtime sequence at queue admission; preserve nonzero upstream event number as optional `source_event_id`; preserve Nose producer tuple; generate one random runtime ID per daemon process; persist and display the composite `(runtime_id,event_id)`; keep legacy records readable but distinguish them from current keys.
**OUT-OF-SCOPE:** Wire byte layout/ABI changes, enforcement/decision authority, host deployment, service/driver operations, soak, unrelated dashboard redesign or feature work.
**CONTRACT IMPACT:** Event ID changes from producer-local to Zig runtime-local after admission. Persistent JSON projections gain `runtime_id` and `source_event_id`. Update all readers and documented contracts in the same transaction.
**ABI IMPACT:** None; fixed 109/133-byte wire event remains byte-identical.
**AUTHORITY IMPACT:** Identity minting is centralized in the Zig pipeline; producers retain provenance only. No policy or host-effect authority changes.
**STATE IMPACT:** Queue slots always carry a nonzero runtime ID. Producer source ID and v3 provenance remain sidecars; runtime ID is immutable after admission.
**TEST IMPACT:** Focused Zig tests for concurrent/unique queue IDs, source-ID preservation and wire-ID replacement; log schema tests; CLI/dashboard compatibility tests; focused Rust deserialization/render test. Run canonical required project test commands as feasible.
**EVIDENCE IMPACT:** Refresh machine maps/evidence index/status after the source commit and bind results to the final source commit. No host or soak claim is part of this patch.

## Flow contract

**Old:** producers use independent counters or zero → queue copies producer number → alerts/evidence persist a bare number → CLI and dashboards join on that ambiguous number.

**New:** producer source number + producer provenance → Zig queue assigns one runtime event ID → detection/forensic/receipt and operator projections retain `(runtime_id,event_id)` plus optional source identity.

**Invariant:** Every accepted event has exactly one nonzero runtime event ID unique within its runtime ID; no source event ID or producer sequence is promoted to runtime identity. No projection reports a successful lookup when the composite key is ambiguous or absent.

## Completion record

**FINAL HEAD:** `f42a5365c83bf2540fb0e1f661a67619585e5a45` (also build source)
**FILES CHANGED:** 35 files across Zig runtime, shared contracts, Rust operator views, Python CLI/dashboard/feedback, tests, ADR/context, and patch evidence.
**OLD FLOW → NEW FLOW:** producer-owned number copied unchanged → Zig assigns runtime-local ID at queue admission and preserves producer number as `source_event_id`; persistent alert/evidence/forensic export carries the process `runtime_id` and readers key on the composite.
**INVARIANT:** every accepted queue event receives a nonzero monotonic runtime ID; process namespace distinguishes restarts; wire layout remains unchanged.
**BUILD RESULT:** `zig build test` PASS (exit 0); `cargo check --manifest-path mouth/Cargo.toml` PASS; `cargo check --manifest-path aegis_dashboard/Cargo.toml` PASS.
**TEST RESULT:** focused Python operator suite PASS, 56/56; Zig project test suite PASS. First pytest invocation completed 56 tests but Windows temp cleanup raised PermissionError; rerun with isolated `--basetemp` passed cleanly.
**WINDOWS RESULT:** compile/test commands executed on Windows; no host install, service, driver, or runtime mutation.
**EVIDENCE LEVEL:** E2 for Zig unit suite; focused consumer tests/builds. No E3+ or host qualification claimed.
**EVIDENCE ARTIFACTS:** this report; test outputs in current session; source test cases in `src/pipeline/event_queue.zig`, `src/forensic/alert_log.zig`, `src/forensic/forensic_log.zig`, and `tests/tools/`.
**ROLLBACK:** revert only the source commit for this patch; do not alter the armed soak candidate or existing user edits.
**REMAINING RISK:** no daemon run/system integration with newly built bundle; machine maps/evidence index must be regenerated after source commit; runtime namespace has no authentication role; older alerts remain legacy and need explicit operator disambiguation.
**OPEN BLOCKERS:** issue #58 remains open pending further producer/consumer audit and system-level evidence; project release signature and soak remain open.
**COMPLETION GATE:** implementation + focused E2 consumer checks PASS; patch record and maps still need final HEAD baseline. This does not qualify the product for release.
