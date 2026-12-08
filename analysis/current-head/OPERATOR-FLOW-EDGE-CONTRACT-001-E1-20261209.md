# OPERATOR-FLOW-EDGE-CONTRACT-001

**PATCH-ID:** `OPERATOR-FLOW-EDGE-CONTRACT-001`
**FLOW-ID:** `CONTROL-001`, `DASHBOARD-WEB-001`
**TARGET RECORDS HEAD:** `a432a5a632267b1506569e4afa1559213e30a8f1`
**TARGET BUILD SOURCE:** `8396bf01c312378a717000d891c989d40b4594ef`
**TARGET FILES:** `FLOW_MAP.json`, `CONTRACT_MAP.json`, `docs/runtime/DASHBOARD_HTTP_CONTRACT.md`, `docs/OPERATOR-SURFACE-MATRIX.md`, `docs/PHASE-1-CLOSEOUT.md`, this report
**TARGET SYMBOLS:** `AegisClient.send`, `query_control`, `_run_cli`, `_admin_gate`, `api_sensor_bind`, `api_policy_reload`, `api_rules_reload`, `api_rules_mutate`
**IN SCOPE:** reconcile source-visible control/web route boundaries and attach contracts to cross-component flow edges.
**OUT OF SCOPE:** runtime changes, CSRF mitigation, browser tests/exploit execution, Windows host/driver/soak/release work.
**CONTRACT IMPACT:** adds unfrozen `CONTRACT-13` for the observed Flask HTTP/CLI dispatch boundary and pins `CONTRACT-04` on CONTROL-001's actual pipe step.
**ABI IMPACT:** none.
**AUTHORITY IMPACT:** removes the implication that capability metadata is itself runtime/browser authorization; Zig remains the authority for control-pipe requests.
**STATE IMPACT:** none.
**TEST IMPACT:** no tests run; JSON/source static checks only.
**EVIDENCE IMPACT:** E1 source/map reconciliation; no integration qualification.

## Result

- **OLD FLOW:** dashboard flow described one capability-gated CLI path, omitting direct AegisClient pipe calls and local-file projections; it did not state the elevated POST CSRF limitation. CONTROL-001 had a root contract but its pipe step lacked an explicit contract field.
- **NEW FLOW:** dashboard contract records loopback routes, direct named-pipe queries, selected fixed-argv CLI subprocesses, and local projections with separate authority and error boundaries. CONTROL step 2 cites CONTRACT-04; dashboard HTTP/dispatch steps cite CONTRACT-13 and the runtime control step cites CONTRACT-04.
- **INVARIANT:** every cross-component edge is assigned the contract that covers that boundary; capability labels are not presented as authentication.
- **BUILD RESULT:** no source/build files changed; source remains `8396bf0`.
- **STATIC RESULT:** both machine-map JSON documents parse; adjacent component edge audit reports no missing or unresolved contract references; `git diff --check` passes.
- **WINDOWS RESULT:** not run; no E5 claim.
- **EVIDENCE LEVEL:** E1.
- **EVIDENCE ARTIFACTS:** this report; `DASHBOARD_HTTP_CONTRACT.md`.
- **ROLLBACK:** revert this records-only map/contract transaction together.
- **REMAINING RISK:** issue #65 CSRF candidate remains open; native driver/adapter runtime reachability and Windows qualification remain unproven.
- **OPEN BLOCKERS:** Phase 1 remains OPEN; issue #66 is tracked until source/map correction is verified and recorded; release remains NOT SHIPPABLE.
- **COMPLETION GATE:** PASS for the specific dashboard/control map mismatch after the final truth and summary checks; not a Phase 1 completion decision.
