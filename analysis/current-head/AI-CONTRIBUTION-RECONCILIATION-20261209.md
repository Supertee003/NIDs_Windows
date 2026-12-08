# AI contribution reconciliation — 2026-12-09

## Snapshot and scope

- Delivery branch: `codex/project-completion`
- Records HEAD before this report: `8ba89211a298f363d278b20da8299962f24c67d4`
- Build source: `8396bf01c312378a717000d891c989d40b4594ef`
- Working tree before this report: only the three owner-edited soak/T20 files were dirty; those files were not read as candidates, changed, or staged.
- `python tools/truth.py verify`: `TRUTH_VALID` at the snapshot.
- Scope: registered Git refs/worktrees, known detached AI worktrees, stash, prior handoff records, `.work`, `.manus/mcp-results`, and `.cloud-attachments` inventory. This reconciles repository-visible contributions; it cannot prove that every message or external AI session has been captured.

## Finding

The visible project history is mostly integrated and has an established records trail; it is not a case for sweeping all AI branches into the delivery branch. The remaining visible work falls into four groups: current source already incorporates it, source behavior is superseded by a later implementation, unvalidated/gated experiments must remain isolated, and gate weakening must be rejected. No safe additional code patch was identified by this inventory that can be merged wholesale.

This does **not** mean the project or Phases 1–7 are complete. Phase 1 remains OPEN and Phases 2–7 remain gated under `AGENTS.md`. Windows E5/kernel IDS qualification is `NOT_PROVEN`; `release_signature` and `soak_24h` are OPEN; the active soak is protected and must be the final step.

## Contributions and disposition

| Source | Observed work | Current disposition |
|---|---|---|
| Detached ETW worktree `b0601c655` | Provider-to-source quota change plus old records/digests | The code intent was ported and then refined into ETW routed-lane pacing in source `8396bf0`; E2 is recorded. Do not cherry-pick its stale records. |
| Detached soak worktree `e0d5ae17` | `SOAK-ACCOUNTING-001` queue-integrity accounting and `SOAK-HARDENING-005` bounded batch drain, mixed with host-soak/scripts/records | No wholesale merge. Current pipeline already has `popEvents` with a bounded 64-event batch in `event_processor.zig`, so the batch-drain behavior is present under the current implementation. The soak accounting changes require a focused contract review; keep deployment/host artifacts out of source integration. |
| `supertee003-loopback-capture-support` @ `16cbbff` | One unique unvalidated loopback capture experiment | Do not merge wholesale; current-source loopback qualification is historical and does not establish current E5/E6. |
| `supertee003-repository-baseline-alignment` @ `5e62f23` | One unique overlapping baseline/WIP commit | No wholesale merge; compare symbols individually only if a current gap is demonstrated. |
| `supertee003-soak-closeout-prep` @ `daf9088` | No unique tracked commits at its tip | No-op for source integration. |
| `closeout/rule-layer-failclosed-001` @ `e8112be` | Two unique commits | Equivalent fail-closed rule-layer behavior is already in current source/history. Do not duplicate. |
| `fix/stopline-truth-ci-signature-001` @ `317693b` | Five unique commits, including `tools/final_audit.py` changes | Reject wholesale merge: reviewed changes remove/relax crypto signature/trust-anchor verification and soak timing/release checks. Any unrelated CI improvement needs its own isolated review. |
| Manus dirty worktree @ `f01bc048` | Dirty `event_processor.zig` reverts fail-closed logic; protected T20/soak files and untracked release audit output | Preserve as-is; do not port the source reversion or overwrite owner artifacts. The fail-open regression was already called out in the 2026-11-19 audit. |
| Manus worktree @ `ef728b3` | Old/dirty maps and historical handoff records | Preserve historical records; they are not current truth. |
| `stash@{0}` `cb4a99c` | FIM duplicate coalescing across minifilter/runtime/telemetry paths | Keep unapplied. This is unvalidated WIP and conflicts with the current measurement-only posture / ADR-0012 attribution boundary. It needs a new decision and evidence before reconsideration. |
| Local `main` @ `83aa07e` | Three unique records-only commits; materially behind current development | Retain for later content review. Do not merge blindly; intended main integration is a separate reviewed transaction. `origin/main` is an ancestor. |
| Copilot detached @ `2d193813`, `.work/clean-run` @ `6ce88d1`, `origin/codex/v1.1-release` @ `f0baadf` | Historical ancestor snapshots | No unique current source contribution to port. |
| `.work/patches/KIDS-001` | Plan to retire production IPS host effects | Superseded in current authority model: detection-only PEP, no host-effect authority. Windows/driver qualification remains unproven. |
| `.work/ingestion-contract/PATCH_DECLARATION.md` (ING-001) | Older WEV1 payload-envelope proposal | Superseded by PAYLOAD-ENVELOPE-V3-001 across Nose, Zig, shared codecs and vectors; do not revive WEV1 as a parallel schema. |
| `.cloud-attachments`, `.manus/mcp-results`, other `.work` scratch | Imported conversation data, opaque blobs, workflow JSON and old run scratch | No direct current code patch identified. Do not treat opaque attachment inventory or old scratch as proof of completion. |

## Current-source evidence already closing visible gaps

- ETW provider/source quotas and aggregate routed-lane pacing: current source `8396bf0`, E2 evidence `ETW-ROUTED-LANE-PACING-001-E2-20261209`.
- Bounded queue consumer batching: `event_queue.popEvents` and the 64-entry consumer batch in `event_processor.zig` are present in current source. The old detached batch-drain commit is not needed.
- PAYLOAD-ENVELOPE-V3-001: current Go, Zig, shared codecs and contract vectors supersede ING-001’s older envelope proposal.
- Operator route inventory: 21 Flask routes recorded in `docs/OPERATOR-SURFACE-MATRIX.md` at E1 (static census, not runtime security qualification).
- External component edges in `FLOW_MAP.json` have declared contracts in the checked snapshot. That does not prove full lifecycle, failure-path, host or operator workflow closure.

## Remaining completion work

1. Finish Phase 1’s system-map and flow-gap closure, including lifecycle/failure paths and operator workflow security; its exit gate is still OPEN.
2. Execute Phases 2–7 in the order and gates defined by the current completion plan. Do not skip to later work because branches contain similarly named records.
3. Re-qualify current build source for Windows E5 and kernel IDS; all older host/loopback evidence tied to different source commits is HISTORICAL.
4. Complete current-tree signing and the armed `soak_24h` last. Do not edit the protected active soak or T20 owner files during this reconciliation.
5. Review local-main-only records and perform an explicit content-reviewed main integration after required phase gates; branch ancestry/counts alone are not evidence of safe integration.

## Completion gate for this report

- Result: AI/worktree inventory completed to repository-visible scope; no wholesale merge recommended.
- Evidence level: E1 inventory and static source-symbol comparison; existing source E2 remains attached only to the named ETW slice.
- Limit: opaque external conversation attachments and unregistered external AI sessions cannot be semantically audited from repository state alone.
- Protected paths: left untouched and unstaged.
