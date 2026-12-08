# PATCH-COMPONENT-MATRIX-TRUTH-001 — Replace stale runtime component matrix

**PATCH-ID:** `COMPONENT-MATRIX-TRUTH-001`
**FLOW-ID:** `DATA-001`, `CONTROL-001`, `BRAIN-002`, `BRIDGE-OPTIONAL-001`, `SHIELD-OPTIONAL-001`, `MOUTH-HEALTH-001`
**TARGET HEAD:** `3bd3afad799c2dcbd7ebf64e3021ae2adccab6d6`
**FINAL BUILD SOURCE:** `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83`
**TARGET FILES:** `docs/runtime/COMPONENT_MATRIX.md`, `tests/security/test_map006_runtime_truth.py`, `EVIDENCE_INDEX.json`, `docs/PROJECT-COMPLETION-PLAN.md`, this report
**TARGET SYMBOLS:** Runtime component census and retired runtime assertions
**IN SCOPE:** Replace current-facing component table with map-backed roles, contracts, commands and qualifications; guard against inventory omissions.
**OUT OF SCOPE:** Runtime source, lifecycle implementation, UI behavior, host qualification, release gates.
**CONTRACT IMPACT:** None; links existing contract and flow IDs.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** Removes obsolete Brain IPS/host-block implications from the current-facing component matrix.
**STATE IMPACT:** None.
**TEST IMPACT:** MAP-006 now requires every declared SYSTEM_MAP component to appear in the matrix and pins its superseded-runbook warning.
**EVIDENCE IMPACT:** E2 source/map documentation regression only.

## Result

**FILES CHANGED:** See commit.
**OLD FLOW → NEW FLOW:** A historical supervisor table described a different product (mandatory Bridge/Brain IPS, notifier, metrics and host blocking) → current component roles and declared edges now match `SYSTEM_MAP`, `FLOW_MAP`, contract and authority truth.
**INVARIANT:** Current docs do not claim a production host effect or mark optional support as required without runtime evidence.
**BUILD RESULT:** No build/runtime source changed.
**TEST RESULT:** `python -m pytest tests/security/test_map006_runtime_truth.py -q` — 16 passed.
**WINDOWS RESULT:** Not run; no E5 claim.
**EVIDENCE LEVEL:** E2 (documentation-to-machine-map regression).
**EVIDENCE ARTIFACTS:** `COMPONENT-MATRIX-TRUTH-001-E2-20261209`, this report.
**ROLLBACK:** Revert the documentation, regression and evidence record together.
**REMAINING RISK:** The matrix explicitly records that full lifecycle/failure graph, driver reachability and Windows qualification remain incomplete.
**OPEN BLOCKERS:** Phase 1 census remains OPEN; release signature, current-source Windows E5 and `soak_24h` remain OPEN.
**COMPLETION GATE:** Current-facing matrix contradiction closed at E2; Phase 1 gate remains OPEN.
