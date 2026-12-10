# AI contributor start page

**Initial reconciliation baseline:** records HEAD `29e8375fa6abea4186e4d2f5dc96b09b6832702c`; current build source `36b9339f8a27b00633543ff62ff0a67140c2c936`. Records-only commits have advanced since that baseline. Always read the live records HEAD with `git rev-parse HEAD`; verify source/maps with `python tools/truth.py verify` before making changes.

## Read in this order

1. [`AGENTS.md`](../AGENTS.md) — mandatory workflow, stop-line rules, patch declaration, evidence levels and protected host boundary.
2. [`OWNER-ACTIONS.md`](OWNER-ACTIONS.md) — current authorization, active soak boundary and owner-only inputs.
3. [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) — canonical phase sequence and exit criteria.
4. [`PHASE-1-CLOSEOUT.md`](PHASE-1-CLOSEOUT.md) — Phase 1 census ledger; [`PHASE-1-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-1-CLOSEOUT-20261210.md) — current-head closeout at `36b9339`; [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md) — historical executed phase-gate record for Phases 1–9.
5. Machine truth: `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`, `build_truth.json`, `runtime_manifest.json`.
6. [`AI-CONTRIBUTION-RECONCILIATION-20261209.md`](../analysis/current-head/AI-CONTRIBUTION-RECONCILIATION-20261209.md) — disposition of AI branches, worktrees, stash and imported scratch at the recorded snapshot.

## Canonical phase numbering

Use `docs/PROJECT-COMPLETION-PLAN.md` numbering for project completion. Phase 0 is the protective guardrail for the already-running candidate and does not block repository-only work. Phases 1–7 prepare the release; Phase 8 is the final soak/release gate. Phase 9 is post-release operations and is outside the gate for declaring the release complete:

| Project plan | Workstream ID | State at snapshot |
|---|---|---|
| Phase 1 | System/component/flow/operator census | PASS (current-head census) at `36b9339` |
| Phase 2 | Forensic integrity | PARTIAL (integrity/privacy PASS; file-sink rotation proof OPEN) at `36b9339` |
| Phase 3 | Multi-language integration | PASS at source/vector/build level; Windows transport integration under Phase 6 |
| Phase 4 | Reliability, security and lifecycle | PASS (E2/E4); forced Windows recovery under Phase 6 |
| Phase 5 | Operator surfaces/dashboard | PASS (E2/E4); visual/browser review under Phase 6 |
| Phase 6 | Verification/Windows qualification | IN PROGRESS (compile PASS; load/install/E5 open) |
| Phase 7 | Release engineering | BLOCKED on owner-held signing material |
| Phase 8 | Final soak/release close | Final release qualification; after Phases 1–7 |
| Phase 9 | Post-release operational readiness | After release close; outside the release-completion gate |

`AGENTS.md` previously labeled FOR/FFI/VER/REL workstreams as Phases 6–9. Those labels were inconsistent with the project plan and are superseded by the project-plan numbering; FOR/FFI/VER/REL remain workstream IDs. STOP-THE-LINE issue [#63](https://github.com/Supertee003/NIDs_Windows/issues/63) records that finding and its documentation resolution. Lifecycle state numbering had a separate source/doc conflict, tracked in [#64](https://github.com/Supertee003/NIDs_Windows/issues/64); the eight-state table now matches source, while supervisor requirements without implementation evidence are marked historical. Never advance a phase from a plan statement alone: its exit gate needs current evidence and an explicit PASS record.

## Current delivery state

- Product authority: detection-only/observe-only; no production host effects.
- Phase 1: PASS (census). Dependency/failure edges, lifecycle, driver reachability, operator security mapping and the Brain wire disposition are recorded; issue [#65](https://github.com/Supertee003/NIDs_Windows/issues/65) keeps its browser proof open under Phase 6.
- Phase 2: current-head integrity/privacy slice PASS at E2/E3, but the file-sink rotation gate remains OPEN; see [`PHASE-2-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md). Phases 3–5: PASS only at the historical source levels recorded in [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md). Phase 6: partial (compile PASS, load/install/E5 open). Phase 7: BLOCKED on the owner's signing key. E1/E2 records do not substitute for Windows E5.
- Release: NOT SHIPPABLE. Current-source Windows E5/kernel qualification is NOT_PROVEN; release signature and final soak gates remain open.
- Soak: the owner-maintained active record and T20 audit files are protected. The final soak is last. Repository work may continue without touching host/deployment state.
- Other worktrees/stashes: use the reconciliation report; do not cherry-pick or merge by branch name/count. Re-review candidates against current source and contracts.

## Per-change completion rule

Work one declared vertical slice at a time. Record old/new flow, invariant, affected contracts/authority/state, verification level, evidence artifact, rollback and open blockers. After source changes, rebuild affected maps and evidence index, run truth checks, and commit the patch transaction. If a stop-line trigger appears, stop source changes, record the finding and resolve it before continuing.
