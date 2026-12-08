# PATCH-DOCS-TRUTH-001 — Reconcile current-facing operator documentation

**PATCH-ID:** `DOCS-TRUTH-001` / stop-line issue #61
**FLOW-ID:** `CONTROL-001`, `MOUTH-HEALTH-001`, `DATA-001`
**TARGET HEAD:** `616bdcbdfb5f3cc12abe1ac9d103d2344da19a47`
**BUILD SOURCE:** `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83`
**TARGET FILES:** `docs/START-HERE.md`, `docs/AEGIS_Operator_Usage_Manual.md`, `docs/AEGIS_Pro_Control_Center_Console.md`, `docs/SPRINT_2_PLAN.md`, `docs/AEGIS_NIDS_New_Roadmap_and_Production_Readiness.md`, `README.md`, `tests/security/test_map006_runtime_truth.py`, `EVIDENCE_INDEX.json`, `docs/PROJECT-COMPLETION-PLAN.md`, this report
**TARGET SYMBOLS:** onboarding source identity, operator WFP/PEP guidance, console action/menu contract, historical planning markers, README architecture link
**IN SCOPE:** Correct active operator guidance and mark old IPS planning as historical; pin current-source claims.
**OUT OF SCOPE:** Runtime behavior, host configuration, service/driver state, release signing and soak state.
**CONTRACT IMPACT:** None. Existing CLI/control/Mouth contracts are clarified in prose.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** Removes implied production WFP enforcement and Mouth-as-PEP claims; current product remains detection-only.
**STATE IMPACT:** None.
**TEST IMPACT:** MAP-006 pins source identity, operator authority, removal of active driver-start instructions, real console command availability, historical plan markers, and the canonical architecture link.
**EVIDENCE IMPACT:** E2 documentation/source regression; doc checker run.

## Result

**FILES CHANGED:** See commit and evidence entry.
**OLD FLOW → NEW FLOW:** Onboarding pointed at `f42a536`/the old soak baseline; operator docs suggested WFP setup, fabricated console `--mode` options and Mouth PEP/WFP status → current source `81b7a3e`, actual console menu, read-only Mouth health role and detection-only authority are stated. Unimplemented/IPS-era plans are marked historical.
**INVARIANT:** A current guide does not instruct an operator to enable host enforcement or infer a host effect from process/provider/policy status.
**BUILD RESULT:** No build/runtime source changed.
**TEST RESULT:** `python -m pytest tests/security/test_map006_runtime_truth.py -q` — 17 passed; `python scripts/doc_checker.py` — 0 FAIL, 0 WARN, 23 checks.
**WINDOWS RESULT:** Not run; no E5 claim.
**EVIDENCE LEVEL:** E2 (documentation-to-current-source/map regression).
**EVIDENCE ARTIFACTS:** `DOCS-TRUTH-001-E2-20261209`, this report.
**ROLLBACK:** Revert the documentation and regression/evidence transaction together.
**REMAINING RISK:** Phase 1 full document census, lifecycle/failure edges and Windows workflow evidence remain open.
**OPEN BLOCKERS:** Phase 1 remains OPEN; release signature, current-source Windows E5 and `soak_24h` remain OPEN.
**COMPLETION GATE:** Issue #61 documentation scope reconciled at E2; Phase 1 gate remains OPEN.
