# DASHBOARD-ELEVATED-POST-CSRF-REVIEW-001

**PATCH-ID:** `DASHBOARD-ELEVATED-POST-CSRF-REVIEW-001`
**FLOW-ID:** `DASHBOARD-WEB-001` → `CONTROL-001`
**TARGET RECORDS HEAD:** `16975fb0b2b9732aa0d76cac8d8ebaa76344a5f1`
**TARGET BUILD SOURCE:** `8396bf01c312378a717000d891c989d40b4594ef`
**TARGET FILES:** `tools/aegisctl/web_dashboard/app.py`, `docs/OPERATOR-SURFACE-MATRIX.md`, this report
**TARGET SYMBOLS:** `api_policy_reload`, `api_rules_reload`, `api_rules_mutate`, `api_sensor_bind`, `_admin_gate`
**IN SCOPE:** read-only source inspection of state-changing routes and their privilege boundary.
**OUT OF SCOPE:** exploit execution, runtime/browser changes, service/host actions, mitigation implementation.
**CONTRACT / ABI / AUTHORITY IMPACT:** no contract or authority change; identifies a potential browser-to-elevated-control trust-boundary gap.
**STATE IMPACT:** none.
**TEST IMPACT:** no tests run; browser exploitability is unproven.
**EVIDENCE IMPACT:** E1 source finding only; no E2+ or host claim.

## Finding

`app.run()` binds to `127.0.0.1`. State-changing POST handlers delegate to the control pipe or CLI and use `_admin_gate()` to check whether the dashboard process is elevated. Static inspection found no Origin/Referer validation, CSRF token, `Sec-Fetch-Site` check, or strict JSON content-type guard in these handlers. In particular, `/api/policy/reload` and `/api/rules/reload` execute without reading a request body. Other mutation routes call `request.get_json(silent=True)`, which does not itself reject a non-JSON request before continuing through route logic.

The implementation is therefore a **CSRF candidate requiring browser verification and fix**, not a proven exploit. No request was sent and no running host was contacted. A browser cross-site form could potentially reach the loopback endpoint while an elevated dashboard is active; loopback binding and process-elevation checks alone do not establish same-origin intent.

## Disposition

- STOP-THE-LINE was filed as [issue #65](https://github.com/Supertee003/NIDs_Windows/issues/65).
- Added the exact route finding to Phase 1 item P1-OPS-03.
- Fix is assigned after Phase 1 passes, in the security/operator implementation phases; required request/browser regressions and Phase 6 Windows workflow proof are listed in issue #65.
- No production runtime files changed. Build source remains `8396bf0`; soak/T20 files remain untouched.
- **Completion gate:** PASS for static inventory/report only. Security exposure remains OPEN; Phase 1 remains OPEN.
