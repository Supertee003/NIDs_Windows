# PATCH-DASHBOARD-CENSUS-001 — Separate operator dashboard surfaces

**PATCH-ID:** DASHBOARD-CENSUS-001  
**FLOW-ID:** OPERATOR-UI-SURFACES-001  
**TARGET HEAD:** records `73ff007111a1518c24373a3a46c2330c538c105b`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`  
**TARGET FILES:** `SYSTEM_MAP.json`, `docs/OPERATOR_COMMAND_MAP.md`, `tests/security/test_map006_runtime_truth.py`, `docs/PROJECT-COMPLETION-PLAN.md`, `EVIDENCE_INDEX.json`, generated truth artifacts  
**TARGET SYMBOLS:** SYSTEM_MAP `dashboard`/`web_dashboard`; Flask routes in `tools/aegisctl/web_dashboard/app.py`; CLI `cmd_dashboard`  
**IN-SCOPE:** Correctly identify native egui, Flask web, and terminal dashboards; record screen-to-API-to-runtime/data mapping and action classes.  
**OUT-OF-SCOPE:** UI redesign or runtime behavior changes, live server start, host mutation, soak activity.

## Contract impact

No runtime or wire contract changed. The map now represents the two graphical dashboards independently, while `aegisctl dashboard` remains the terminal view. The human operator map lists each Flask screen, route, data/runtime source and action class.

## ABI / authority / state impact

- ABI impact: none.
- Authority impact: none. Web operations remain delegated to `aegisctl`; privileged capabilities gate rule/policy changes and sensor rebinding. Dashboard does not authorize host effects.
- State impact: none.
- Test impact: regression coverage distinguishes native and web dashboard entries and checks loopback binding/CLI view; existing dashboard tests run.
- Evidence impact: E2 focused source/map/UI regression only; native UI behavior and Windows integration are not proven.

## Flow change

**Old:** SYSTEM_MAP called the egui native GUI a web backend and did not model the Flask console as its own component; operator command mapping lacked screen-to-route-to-source detail.  
**New:** `aegis_dashboard` = optional Rust/egui native GUI; `tools/aegisctl/web_dashboard` = optional Flask loopback UI → local `aegisctl` / control-pipe projections; `aegisctl dashboard` = terminal projection. The command map specifies those browser routes and sources.

## Invariant

Each operator surface has one explicit entrypoint and boundary; UI actions are classified by effect and route through the existing CLI/control authority.

## Verification

- `python -m pytest tests/security/test_map006_runtime_truth.py tests/tools/test_web_dashboard.py --basetemp <fresh-temp> -q`: **52 passed**.
- `python scripts/doc_checker.py`: **0 FAIL / 0 WARN / 23 checks**.
- `python tools/truth.py verify`: **TRUTH_VALID** at the pre-commit records head with build source `f42a536`.
- Windows/native UI result: **NOT RUN**; no E5 claim.
- Evidence level: **E2** focused regression only.

## Rollback

Revert this records-only transaction. No application runtime or host state changed.

## Remaining risk / blockers

The native dashboard and Flask console still need end-to-end workflow qualification and accessibility/error-state review. The broad component census remains Phase 1 OPEN; project completion and release remain blocked by later gates, and final soak remains last.

## Completion gate

PASS for dashboard identity and mapping reconciliation; Phase 1 remains OPEN.
