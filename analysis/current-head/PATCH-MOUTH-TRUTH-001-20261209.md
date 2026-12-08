# PATCH-MOUTH-TRUTH-001 — Mouth and operator surface source truth

**PATCH-ID:** `MOUTH-TRUTH-001` + `OPERATOR-CENSUS-001`
**FLOW-ID:** `MOUTH-HEALTH-001`, `CONTROL-001`
**TARGET HEAD:** `ca5d38ea3ab845c2170593f35ba2ad1aa7d3f791`
**FINAL HEAD:** `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83`
**TARGET FILES:** `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`, `shared/protocol/mouth_health_v1.md`, `docs/OPERATOR-SURFACE-MATRIX.md`, `tests/security/test_map006_runtime_truth.py`, this report, project completion plan
**TARGET SYMBOLS:** Mouth component, `aegisctl` component, Plane E ownership, `CONTRACT-08`, `MOUTH-HEALTH-001`, `CONTROL-001` layer references
**IN SCOPE:** Reconcile machine maps and operator documentation against current Mouth, CLI, web and native dashboard source.
**OUT OF SCOPE:** Runtime behavior changes, UI redesign, Windows host changes, release signing, soak, enabling host effects.
**CONTRACT IMPACT:** Adds Mouth's own health JSON projection as `CONTRACT-08`; records its dependency on active `CONTRACT-04 system.health`; adds `system.health` to the read-command list.
**ABI IMPACT:** None to compiled ABI. `shared/` contract documentation is a declared source/build-truth input under ADR-0008 and therefore advances the source commit when this patch is committed.
**AUTHORITY IMPACT:** Clarifies Mouth/aegisctl as operator presentation/control clients only. No policy or host-effect authority is added.
**STATE IMPACT:** None.
**TEST IMPACT:** Adds MAP-006 source/map regression assertions.
**EVIDENCE IMPACT:** Adds E2 map/source regression evidence; no host evidence.

## Result

**FILES CHANGED:** See commit and evidence entry.
**OLD FLOW → NEW FLOW:** Mouth was mapped as Plane C, log-only and without a control channel → optional Plane E presenter that requests read-only `system.health`, labels log-derived fallback, and serves its own local health projection. The canonical `aegisctl` operator client is now a declared component. A grouped surface matrix connects CLI, terminal dashboard, native egui, Flask routes, Mouth and TypeScript authoring to their real runtime edges and mutation boundaries.
**INVARIANT:** Operator surfaces may display detection and evidence state; no surface may authorize a production host effect. Unavailable runtime data stays unavailable/unknown or a clearly labeled fallback.
**BUILD RESULT:** No production runtime code or compiled build behavior changed; the source-truth pointer advances because `shared/` protocol contracts are tracked source paths.
**TEST RESULT:** `python -m pytest tests/security/test_map006_runtime_truth.py -q` — 15 passed.
**WINDOWS RESULT:** Not run; no E5 claim. Mouth named-pipe ACL and end-to-end UI workflow qualification remain open.
**EVIDENCE LEVEL:** E2 (source/map contract regression only).
**EVIDENCE ARTIFACTS:** `MOUTH-TRUTH-001-E2-20261209`, this report.
**ROLLBACK:** Revert this records/contract transaction; no runtime state or host deployment is involved.
**REMAINING RISK:** This is not the full Phase 1 census. Native dashboard/Flask workflow behavior, optional component reachability, Windows named-pipe security and complete dependency/failure edges still need qualification.
**OPEN BLOCKERS:** Phase 1 census remains OPEN; release signature, Windows E5 qualification and `soak_24h` remain OPEN.
**COMPLETION GATE:** Patch evidence PASS at E2; Phase 1 gate remains OPEN.
