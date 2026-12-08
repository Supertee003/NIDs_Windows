# ETW-ROUTED-LANE-PACING-001 — Aggregate source-lane pacing

- **PATCH-ID:** ETW-ROUTED-LANE-PACING-001
- **FLOW-ID:** FFI-002
- **TARGET HEAD:** `d59ee22ef2c4cc387f0e631652e1e193395da54c`
- **FINAL HEAD:** `8396bf01c312378a717000d891c989d40b4594ef`
- **TARGET FILES:** `src/pipeline/telemetry_threads.zig`, `FLOW_MAP.json`, `docs/runtime/QUEUE_SEMANTICS.md`, `EVIDENCE_INDEX.json`
- **TARGET SYMBOLS:** ETW provider routing, `paceEtwShare`, `etwSharePressure`, `currentEtwRoutedLaneOccupancy`
- **IN-SCOPE:** make session pacing account for all semantic EventSource lanes used by ETW after provider routing was split.
- **OUT-OF-SCOPE:** queue sizing, loss-budget changes, event schema/ABI, Windows host work.
- **CONTRACT IMPACT:** clarifies internal FFI-002-to-queue flow; no external contract changed.
- **ABI IMPACT:** none.
- **AUTHORITY IMPACT:** none; ETW remains telemetry/evidence only.
- **STATE IMPACT:** no persistent state; queue pressure is read-only.
- **TEST IMPACT:** pure tests cover process/file/registry lane pressure and saturating addition.
- **EVIDENCE IMPACT:** current-source E2 unit proof only.

## Result

- **OLD FLOW → NEW FLOW:** ETW session paced only on `capture_etw` occupancy → pacing and storm pressure use the aggregate occupancy of `capture_etw`, `capture_fim`, and `capture_registry`.
- **INVARIANT:** queue occupancy is an aggregate by EventSource ordinal. FIM/Registry ordinals may also contain non-ETW producers; the implementation and documentation do not label them ETW-only counters.
- **BUILD/TEST RESULT:** `zig build test` exit 0.
- **WINDOWS RESULT:** NOT_PROVEN.
- **EVIDENCE LEVEL:** E2.
- **EVIDENCE ARTIFACTS:** this report; `ETW-ROUTED-LANE-PACING-001-E2-20261209` in `EVIDENCE_INDEX.json`.
- **ROLLBACK:** revert source commits `119beb1` and `8396bf0`, then rebaseline maps.
- **REMAINING RISK:** Windows ETW buffer behavior and `events_lost` under sustained routed-lane pressure need E5 measurement.
- **OPEN BLOCKERS:** Phase 1 lifecycle/driver/operator census and Windows qualification; Phases 2–7 remain gated.
- **COMPLETION GATE:** E2 slice PASS; Phase 1 remains OPEN.
