# Phase 1 closeout ledger

**Initial audit baseline:** records HEAD `29e8375fa6abea4186e4d2f5dc96b09b6832702c`; build source `8396bf01c312378a717000d891c989d40b4594ef`. Records-only updates have advanced the tip; read live HEAD before continuing.
**State:** `IN_PROGRESS`; exit gate `OPEN`.
**Authority:** [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) § Phase 1. This ledger decomposes that gate; it cannot promote the phase to PASS by itself.

Phase 1 is the census/contract-ownership gate. It must classify every component and edge, including what remains unknown and who/which phase will prove it. Actual Windows qualification belongs to Phase 6. The records below explicitly distinguish map/source visibility from runtime qualification.

## Work already recorded

| Area | Current record | Limit |
|---|---|---|
| Components | 15 SYSTEM_MAP components appear in `docs/runtime/COMPONENT_MATRIX.md`; MAP-006 regression pins map coverage | Does not prove runtime reachability on Windows |
| Cross-component flows | 22 named flows in FLOW_MAP; 13 primary contracts plus supplementary contracts; CONTROL-001 transport and DASHBOARD-WEB-001 route/CLI edges now cite explicit contracts | Declared path is not end-to-end integration proof; source/map mismatch correction is tracked by issue #66 |
| Operator surfaces | `docs/OPERATOR-SURFACE-MATRIX.md` maps CLI, native dashboard, web dashboard, Mouth and TypeScript surfaces; 21 Flask routes inventoried | Static census only; Windows/browser security and workflow tests remain unproven. STOP-THE-LINE issue #65: elevated POST mutations have no source-visible Origin/CSRF/content-type guard |
| Authority | AUTHORITY_MAP and current matrices classify optional/support components and detection-only authority | Does not establish driver signature/load or host behavior |
| AI workspaces | [`AI-CONTRIBUTION-RECONCILIATION-20261209.md`](../analysis/current-head/AI-CONTRIBUTION-RECONCILIATION-20261209.md) records branches, worktrees, stash and scratch dispositions | Repository-visible inventory only; external AI sessions/opaque blobs cannot be proven complete |
| Phase numbering | [`AI-START-HERE.md`](AI-START-HERE.md) establishes the project-plan numbering and maps FOR/FFI/VER/REL IDs | Records-only documentation reconciliation; no phase gate is thereby closed |
| Runtime lifecycle vocabulary | `RUNTIME_CONTRACT.md` §2–2.1 matches the eight source enum values and structural transitions; supervisor requirements in §3–8 are explicitly historical unless evidenced | State vocabulary reconciliation is not runtime/Windows lifecycle proof; STOP-THE-LINE issue #64 |
| Per-component lifecycle census | [`COMPONENT-LIFECYCLE-CENSUS.md`](../docs/runtime/COMPONENT-LIFECYCLE-CENSUS.md) statically maps startup/failure/stop ownership across all 15 components and records three detached/background-thread join gaps | E1 only; does not prove Windows/runtime execution |

## Open census items

| ID | Status | Required work | Acceptance evidence | Later proof owner/phase |
|---|---|---|---|---|
| P1-COMP-01 | IN_PROGRESS | Complete per-component startup, readiness, degraded, disconnect, restart and shutdown/failure classification; connect each state transition to the responsible flow/contract and health surface | Source-backed lifecycle/failure table covers all 15 components; each unknown has owner and disposition; map and human matrix agree | Runtime fixes as required in Phases 2–5; Windows lifecycle qualification in Phase 6 |
| P1-EDGE-02 | IN_PROGRESS | Close exact source reachability for WFP/minifilter drivers, ETW helper, native adapters, Bridge, Shield, Brain, Mouth and both dashboard implementations; retain optional/test-only/support-only distinctions | For every declared edge: producer/consumer symbols and files, build artifact, contract, runtime reachability status, failure behavior, and qualification level. Dashboard/control contract references are now explicit; driver/runtime reachability remains open. | Current-source Windows reachability and lifecycle proof in Phase 6 |
| P1-OPS-03 | IN_PROGRESS | Complete security classification for operator entrypoints, control pipe, local dashboard routes and mutations, role/capability checks, browser request protections and error/freshness paths. Source review found elevated POST routes `/api/policy/reload`, `/api/rules/reload`, `/api/rules/mutate`, `/api/sensor/bind` without source-visible Origin/CSRF/strict-JSON protection; see STOP-THE-LINE issue [#65](https://github.com/Supertee003/NIDs_Windows/issues/65). | For the Phase 1 census, map every entrypoint and record authn/authz, mutation, trust boundary and failure behavior; keep the CSRF candidate labeled and assigned to issue #65. Do not claim an exploit without browser proof. The security mitigation and focused request/browser regression remain required downstream work; this finding is not silently treated as accepted product risk. | Security fix in Phase 4/5; Windows browser workflow proof in Phase 6 |
| P1-BRAIN-04 | IN_PROGRESS | Record the versioning/compatibility decision for Brain UDP offer and sensor-pipe return protocol; current contract marks the wire legacy-unversioned/permissive | Accepted versioned contract or accepted limitation with explicit compatibility and malformed-input behavior; producer/consumer ownership is unambiguous | Protocol implementation, if selected, in Phase 3; integration proof in Phase 6 |
| P1-DASH-05 | IN_PROGRESS | Reconcile screen/workflow completeness and data provenance across Flask, native egui and terminal dashboard, including loading/empty/stale/degraded/permission-error states | Every in-scope workflow maps from screen to command/API to runtime source and has an explicit unsupported/unknown disposition | Behavior work in Phase 5; Windows workflow evidence in Phase 6 |
| P1-DOC-06 | IN_PROGRESS | Sweep current-facing docs and handoffs for stale source SHAs, duplicate phase numbering, retired host-effect language and conflicting “done” claims | Current docs point to this page; stale records are clearly historical; stop-line contradictions are closed with current-source verification | Before Phase 1 exit |
| P1-LIFE-07 | IN_PROGRESS | Continue the lifecycle/failure audit beyond state names: verify per-component startup, recovery, shutdown and resource cleanup claims against current source; demote unimplemented supervisor requirements | Component-by-component source/symbol/status matrix; no legacy timeout/restart/PID/log guarantee presented as current without proof | Runtime fixes in Phases 2–5; Windows lifecycle proof in Phase 6 |

## Gate decision

**Do not mark PASS yet.** The existing source/machine census is substantial, but the records explicitly say lifecycle/failure coverage, complete runtime reachability classification, operator security mapping, Brain wire disposition and dashboard workflow coverage remain open. Phase 1 closes only when every P1 row has an explicit PASS or accepted limitation with evidence, a named downstream owner/phase for residual runtime/Windows work, and the maps, component matrix, operator matrix and this ledger agree.

For each row, use `NOT_STARTED`, `IN_PROGRESS`, `BLOCKED`, `PASS`, `NOT_PROVEN`, or `ACCEPTED_LIMITATION` and attach its evidence artifact and source hash. The row stays open when evidence is only historical or below the level required by the claim. Do not use a completion percentage.
