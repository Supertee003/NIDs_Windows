# OPERATOR-ROUTES-CENSUS-001 — Flask endpoint inventory

- **PATCH-ID:** OPERATOR-ROUTES-CENSUS-001
- **FLOW-ID:** DASHBOARD-WEB-001
- **TARGET HEAD:** `d59ee22ef2c4cc387f0e631652e1e193395da54c`
- **FINAL HEAD:** records-only rebaseline pending
- **TARGET FILES:** `docs/OPERATOR-SURFACE-MATRIX.md`, `docs/AEGIS_Pro_Control_Center_Console.md`, `EVIDENCE_INDEX.json`
- **TARGET SYMBOLS:** Flask route decorators in `tools/aegisctl/web_dashboard/app.py`
- **IN-SCOPE:** enumerate current endpoints and classify their operator authority.
- **OUT-OF-SCOPE:** UI redesign, auth implementation, host execution and runtime/browser qualification.
- **CONTRACT IMPACT:** documentation only; reflects existing `DASHBOARD-WEB-001` routes.
- **ABI IMPACT:** none.
- **AUTHORITY IMPACT:** labels POST routes as mutations and GET routes as projections/checks.
- **STATE IMPACT:** none.
- **TEST IMPACT:** static AST enumeration only; no application import or test runner.
- **EVIDENCE IMPACT:** E1 source inspection; not runtime proof.

## Result

The prior human matrix did not enumerate every registered route. Static inspection found 21 route decorators. The matrix now includes all 21, distinguishes the three health/stream classes from daemon health, and marks all POST mutations as role/capability gated. No source behavior changed.

- **INVARIANT:** no UI route is represented as host-effect authority; runtime success still depends on the control-plane result.
- **WINDOWS RESULT:** NOT_PROVEN.
- **EVIDENCE ARTIFACTS:** this report; `OPERATOR-ROUTES-CENSUS-001-E1-20261209` in `EVIDENCE_INDEX.json`.
- **ROLLBACK:** revert the records-only census commit.
- **REMAINING RISK:** browser security and end-to-end workflow remain unqualified.
- **OPEN BLOCKERS:** Phase 1 complete dependency/lifecycle census and Windows qualification. Phases 2–7 remain gated.
- **COMPLETION GATE:** route census E1 PASS; Phase 1 remains OPEN.
