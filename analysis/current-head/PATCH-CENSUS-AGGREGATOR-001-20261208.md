# PATCH-CENSUS-AGGREGATOR-001 — Classify the Go alert sidecar by runtime reachability

**PATCH-ID:** CENSUS-AGGREGATOR-001-20261208
**FLOW-ID:** daemon NDJSON evidence log -> optional Go alert sidecar -> loopback REST operator query
**TARGET HEAD:** records `3bd62a2b8cca418c486cca9d8cced98a99b011e4`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`
**TARGET FILES:** `SYSTEM_MAP.json`, `tests/security/test_map006_runtime_truth.py`, `EVIDENCE_INDEX.json`, this record and regenerated inventory/reference/report artifacts.
**TARGET SYMBOLS:** `SYSTEM_MAP.components[aggregator]`, `test_go_aggregator_is_an_optional_local_log_sidecar`.
**IN-SCOPE:** Reconcile aggregator role/plane with source reachability: local NDJSON tail/normalization, in-memory dedup/session correlation and loopback REST; explicitly keep it outside CanonicalEvent production and the canonical golden path.
**OUT-OF-SCOPE:** Implement multi-node ingestion, change aggregator code/API, add it to the production path, host operations, soak, release gate changes.
**CONTRACT IMPACT:** System map describes existing local sidecar contract; no wire change.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** No acquisition, detection, policy, or host-effect authority added.
**STATE IMPACT:** Records/maps/tests only.
**TEST IMPACT:** MAP-006 regression for role/plane/classification and absence from production golden path; focused test plus truth verification.
**EVIDENCE IMPACT:** E1 source/map reconciliation, pinned by an E2 regression test.

## Completion record

**FINAL RECORDS TIP:** read current `git rev-parse HEAD`; build source remains `f42a5365c83bf2540fb0e1f661a67619585e5a45`.
**FILES CHANGED:** `SYSTEM_MAP.json`, `tests/security/test_map006_runtime_truth.py`, `EVIDENCE_INDEX.json`, regenerated inventory/reference and rebuild report, this record.
**OLD → NEW:** PLANE-A “Multi-node event aggregation” → PLANE-E optional local alert aggregation/session-correlation sidecar consuming daemon NDJSON and serving loopback REST.
**INVARIANT:** remains SUPPORT, absent from production golden path, emits no CanonicalEvent and has no Zig ingress or policy/host-effect authority.
**BUILD RESULT:** no product build; records-only map/test change.
**TEST RESULT:** `pytest tests/security/test_map006_runtime_truth.py` PASS, 7/7; `python tools/truth.py verify` PASS (`TRUTH_VALID`).
**WINDOWS RESULT:** no host/runtime changes.
**EVIDENCE LEVEL:** E1 source/map reconciliation pinned by an E2 regression test; no runtime deployment claim.
**EVIDENCE ARTIFACTS:** this record and EVIDENCE_INDEX entry `CENSUS-AGGREGATOR-001-E2-20261208`.
**ROLLBACK:** revert this records-only commit; the old map role returns and the new regression fails.
**REMAINING RISK:** aggregator's service install/lifecycle and operator auth of mutating `/api/purge` require separate census; no current host deployment evidence.
**OPEN BLOCKERS:** broader Phase 1 census and open findings in issue #48; release remains NOT SHIPPABLE.
**COMPLETION GATE:** the map/source role contradiction is reconciled; Phase 1 component census remains open.
