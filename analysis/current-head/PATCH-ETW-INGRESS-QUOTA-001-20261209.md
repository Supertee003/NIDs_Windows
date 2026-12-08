# ETW-INGRESS-QUOTA-001 — Provider source quota isolation

- **PATCH-ID:** ETW-INGRESS-QUOTA-001
- **FLOW-ID:** FFI-002
- **TARGET HEAD:** `61cb0a84a150203cd00d4ed8558a48f609b76b7e`
- **FINAL HEAD:** `d59ee22ef2c4cc387f0e631652e1e193395da54c`
- **TARGET FILES:** `src/pipeline/telemetry_threads.zig`, `FLOW_MAP.json`, `EVIDENCE_INDEX.json`
- **TARGET SYMBOLS:** `etwCallback`, `flushDeleteAggregate`, `sourceForEtwProvider`
- **IN-SCOPE:** route ETW provider families into their existing bounded EventQueue source quotas and describe the flow.
- **OUT-OF-SCOPE:** queue sizing/policy, ETW ABI, wire format, detector authority, host behavior.
- **CONTRACT IMPACT:** clarifies internal source attribution in FFI-002; no external contract changed.
- **ABI IMPACT:** none.
- **AUTHORITY IMPACT:** none; ETW remains evidence-only.
- **STATE IMPACT:** queue accounting uses the existing semantic source ordinal.
- **TEST IMPACT:** callback test checks provider-to-source mapping; full Zig suite.
- **EVIDENCE IMPACT:** E2 source proof only.

## Result

- **FILES CHANGED:** ETW callback, flow map, evidence index, report and generated truth maps.
- **OLD FLOW → NEW FLOW:** all ETW provider records shared `capture_etw` quota → process/file/registry records use `capture_etw`/`capture_fim`/`capture_registry` respectively.
- **INVARIANT:** provider lane separation affects only bounded ingress accounting; event kind and downstream rule selection remain independently classified.
- **BUILD RESULT:** no Windows C build performed.
- **TEST RESULT:** `zig build test` exit 0.
- **WINDOWS RESULT:** NOT_PROVEN.
- **EVIDENCE LEVEL:** E2.
- **EVIDENCE ARTIFACTS:** this report; `ETW-INGRESS-QUOTA-001-E2-20261209` in `EVIDENCE_INDEX.json`.
- **ROLLBACK:** revert source commit `d59ee22ef2c4cc387f0e631652e1e193395da54c` then rebaseline records/maps.
- **REMAINING RISK:** runtime provider-to-source mapping still needs Windows event exercise and quota/load qualification.
- **OPEN BLOCKERS:** Phase 1 complete edge census and Windows qualification; Phases 2–7 remain gated.
- **COMPLETION GATE:** slice E2 PASS; Phase 1 remains OPEN.
