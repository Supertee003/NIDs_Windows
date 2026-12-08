# Branch and worktree reconciliation — 2026-12-09

## Snapshot

- Current delivery branch: `codex/project-completion`
- Current records HEAD before this audit record: `4c677b454ad2fd0c7d84a0659fbbf39f1efb9f2a`
- Current build source: `d59ee22ef2c4cc387f0e631652e1e193395da54c`
- Local `main`: `83aa07ecf5783336f059e4a77335457b27285897`
- `origin/main`: `ff1a33e`
- Current worktree has only the three protected owner-edited soak/T20 paths dirty. They were left untouched.

This is a read-only branch disposition except for the separately documented ETW ingress quota slice already ported and verified at E2. Commit counts below are `git rev-list --left-right --count HEAD...ref` at the snapshot; the left number is current-branch-only history, the right number is ref-only history. A count does not imply content is safe or applicable.

## Refs and decisions

| Ref / worktree | Snapshot | Ref-only commits | Disposition |
|---|---:|---:|---|
| `backup/pre-stoplane-port-1e2da48` | `1e2da48` | 0 | Ancestor; no unique content. Historical E5 labels do not qualify current source. |
| `codex/gap-closure-20261119` | `d7b6e03` | 0 | Ancestor; no unique content. |
| `codex/loopback-capture-v2.1.0` | `ca86d9b` | 0 | Ancestor; no unique content. |
| `codex/o2-etw-context` | `3b27e18` | 0 | Ancestor; no unique content relative to this source. |
| `integration/logpath-on-codex` | `85b24b5` | 0 | Ancestor; no unique content. Host-deployment records remain historical and do not authorize host changes. |
| `merge/main-into-logpath-20261205` | `a1c7979` | 0 | Ancestor; no unique content. |
| `codex/stopline-truth-reconcile` | `ef728b3` | 0 | Ancestor; preserve its dirty/untracked worktree records; do not overwrite. |
| `closeout/rule-layer-failclosed-001` | `e8112be` | 2 | Do not cherry-pick duplicate source/records. Current source already has the equivalent fail-closed layer selection and tests via later rebase work. |
| `fix/stopline-truth-ci-signature-001` | `317693b` | 5 | No raw merge. Prior review found changes weakening crypto/soak/final-audit gates; assess individual independent CI fixes before any port. |
| `supertee003-loopback-capture-support` | `16cbbff` | 1 | Unvalidated WIP, superseded/overlapping; do not merge wholesale. |
| `supertee003-repository-baseline-alignment` | `5e62f23` | 1 | Unvalidated overlapping WIP with protected gate records; do not merge wholesale. |
| `supertee003-soak-closeout-prep` | `daf9088` | 0 | No unique commits relative to current source. |
| `main` | `83aa07e` | 3 | Three ref-only records commits; retain their records for content review. Main is materially behind current development and tree-level changes are broad. Do not merge blindly; prepare an explicit merge/rebase reconciliation after the Phase 1 and all source/record checks. |
| `origin/main` | `ff1a33e` | 0 | Ancestor of current branch. |
| `origin/codex/v1.1-release` | `f0baadf` | 0 | Ancestor of current branch. |

### Detached worktrees

| Worktree tip | Disposition |
|---|---|
| `2d193813` Copilot prewarm | Ancestor/historical; no unique content. |
| `b0601c655` ETW quota branch | Its provider-to-source quota fix has been ported as `ETW-INGRESS-QUOTA-001` at `d59ee22`, tested by `zig build test`, and rebaselined in records commit `4c677b4`. Do not cherry-pick its stale records/digests. |
| `e0d5ae17` soak hardening/accounting | Contains multiple source and soak/host records. No wholesale merge; compare each source patch against current behavior, and do not import deployment evidence or mutate the active soak. |
| `f01bc048` WIP | Dirty tree includes a source reversion of fail-closed rule-layer behavior and protected T20/owner artifacts. Do not port the reversion or overwrite the worktree. |

## Main integration boundary

Current `HEAD` and local `main` share merge base `b59d31c`; local main has three records-only unique commits while current development carries a much larger source/records delta. The user’s intention is eventual integration to main. Integration must therefore be an explicit content-reviewed merge transaction after gate ordering and truth rebaseline, not a fast-forward assumption or branch-name sweep. No merge to main was performed in this audit.

## Phase gate

Phase 1 is still OPEN. Per `docs/PROJECT-COMPLETION-PLAN.md`, Phase 2 cannot start before the Phase 1 exit gate passes; Phases 2–7 are therefore not complete and remain gated. This branch review does not claim a phase completion. The active soak and protected T20 files remain untouched.
