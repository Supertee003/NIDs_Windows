# DASHBOARD-ROUTE-CENSUS-002 — E1

**Date:** 2026-12-09
**Records HEAD before patch:** `31ab7079263d7bcc61ee8358a2b6062761a171bc`
**Build source:** `8396bf01c312378a717000d891c989d40b4594ef`
**Evidence level:** E1, static Python AST and documentation inspection.

## Finding

AST traversal of Flask route decorators in `tools/aegisctl/web_dashboard/app.py` produced 20 method/path/handler registrations. The operator matrix claimed 21 while its endpoint table had 19 rows and omitted the explicit `POST /api/policy/reload` row.

## Resolution

The endpoint table now records all 20 method/path/handler registrations, including `api_policy_reload`; the summary and Phase 1 ledger now say 20. The four elevated POST routes remain linked to open CSRF candidate #65. This is route inventory only and makes no browser exploit or runtime security claim.

## Verification boundary

No tests, Flask server/browser, runtime, host, driver, or soak were run. Phase 1 remains OPEN; Windows workflow/security qualification remains unproven.
