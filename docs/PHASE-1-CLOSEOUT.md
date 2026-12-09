# Phase 1 closeout ledger

**Baseline:** build source `09540865d7237f7f0c2ecdf653197d5f2554bb7e`; read live HEAD with `git rev-parse HEAD`.
**State:** `PASS` (census gate); exit gate `CLOSED` at census level on 2026-12-09.
**Authority:** [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) § Phase 1. This ledger decomposes that gate.
**Phase record:** [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md).

Phase 1 is the census/contract-ownership gate. It classifies every component
and edge, including what remains unknown and who/which phase will prove it.
It does not claim Windows qualification; that belongs to Phase 6.

## Recorded census artifacts

| Area | Record | Limit |
|---|---|---|
| Components | 15 SYSTEM_MAP components in `docs/runtime/COMPONENT_MATRIX.md`; MAP-006 pins map coverage | Does not prove runtime reachability on Windows |
| Cross-component edges | [`CROSS-COMPONENT-REACHABILITY-CENSUS-E1-20261209.md`](../analysis/current-head/CROSS-COMPONENT-REACHABILITY-CENSUS-E1-20261209.md): 15/15 components in mapped flows, 17 directed component pairs, every layer path exists, every contract ID resolves, no audit exception | E1 static source-path proof only |
| Lifecycle/failure | [`COMPONENT-LIFECYCLE-CENSUS.md`](runtime/COMPONENT-LIFECYCLE-CENSUS.md): startup, readiness, failure and shutdown owner for all 15 components plus residual proof ownership per component | E1; Windows execution NOT_PROVEN |
| Operator surfaces | [`OPERATOR-SURFACE-MATRIX.md`](OPERATOR-SURFACE-MATRIX.md): 20 Flask routes, CLI, native dashboard, Mouth, TypeScript and a screen-to-workflow disposition table | Static census; browser/UI workflow unproven |
| Authority | AUTHORITY_MAP and current matrices classify optional/support components and detection-only authority | Does not establish driver signature/load or host behavior |
| AI workspaces | [`AI-CONTRIBUTION-RECONCILIATION-20261209.md`](../analysis/current-head/AI-CONTRIBUTION-RECONCILIATION-20261209.md) | Repository-visible inventory only |
| Phase numbering | [`AI-START-HERE.md`](AI-START-HERE.md) maps FOR/FFI/VER/REL IDs onto the project phases | Records-only reconciliation |

## Final row disposition

| ID | Status | Evidence | Residual owner |
|---|---|---|---|
| P1-COMP-01 | **PASS** | 15-component lifecycle/failure table with startup, readiness, degraded, disconnect and stop behavior, each row linked to its source path and downstream proof owner | Windows lifecycle run in Phase 6 |
| P1-EDGE-02 | **PASS** | 17 directed cross-component edges with producer/consumer files, flow IDs, contract IDs and a reachability disposition; optional/support/test-only classes are explicit; no unclassified edge or unresolved contract reference | Windows reachability in Phase 6 |
| P1-OPS-03 | **PASS** (mitigation recorded) | Every operator entrypoint is classified read-only, advisory or mutating. The four elevated POST routes are guarded by `CSRF-ORIGIN-001` (`X-Aegis-Console`, same-origin, strict JSON) with request-level proof; issue #65 keeps the browser proof open | Browser-origin proof in Phase 6 |
| P1-BRAIN-04 | **PASS** | CONTRACT-11 is now version 2 with an explicit `v` field, strict negotiation, refusal rules, shared vectors and a documented authority boundary ([`brain_advisory_v1.md`](../shared/protocol/brain_advisory_v1.md)) | Cross-process Windows run in Phase 6 |
| P1-DASH-05 | **PASS** | Screen-to-workflow disposition table covers install, preflight, component status, capture, rules/policy, incidents, forensics, configuration and logs for all five surfaces, with explicit "Not present" cells | Workflow implementation/visual review in Phase 5/6 |
| P1-DOC-06 | **PASS** | Current-facing docs carry this source stamp; stale phase claims were replaced; stop-line issues #63/#64/#65/#66 were reconciled or assigned | Ongoing per-change rule |
| P1-LIFE-07 | **PASS** | Per-component source/symbol review with residual ownership; three detached-thread stop paths are named as review items rather than silently accepted | Stop/join regression in Phase 4; Windows proof in Phase 6 |

## Gate decision

**PASS for the Phase 1 census gate.** Every P1 row has a recorded disposition,
every component and directed edge is classified, optional/support-only
boundaries are explicit, and the maps, component matrix, operator matrix and
this ledger agree at the current source.

This gate does not assert runtime or Windows behavior. Residual items keep a
named owner and phase, and none of them is allowed to become an unreported
gap. Issue #65 stays open for browser proof; issue #50 stays open for signed
kernel load/unload.
