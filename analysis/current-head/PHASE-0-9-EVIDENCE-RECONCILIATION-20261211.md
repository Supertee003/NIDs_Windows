# Phase 0–9 Evidence Reconciliation — 2026-12-11

**PATCH-ID:** `REC-PHASE-0-9-001` (records-only reconciliation; no product source change)
**FLOW-ID:** `TRUTH-CONTEXT-003` / `CONTROL-001` (status provenance and operator/security boundary; no runtime-flow behavior changed)
**Target records HEAD:** `1d769a740e9dd843fa3980d0f4874e02b13e9c81`
**Build source:** `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`
**Branch:** `codex/project-completion`
**Pre-change working-tree status:** pre-existing untracked `.tmp/` and `release/aegis-nids-windows-6.0.0-current-86b4d2a-20261211_024115/`; neither inspected for ownership, modified, or removed.
**Scope:** repository evidence/status reconciliation only. No source, machine map, owner-maintained T20/soak record, host, service, driver, installer, browser, signing key, schedule, or monitor was changed or operated.

## Patch transaction declaration

- **Target files/symbols:** this new audit record only; no existing owner-maintained files are targets.
- **In scope:** compare canonical Phase 0–9 acceptance criteria with records at the stated source identity; distinguish source-level subgates, current-source verification, Windows E5, owner-controlled release evidence, and unresolved conflicts; recommend safe next work.
- **Out of scope:** changing any gate verdict, editing `AGENTS.md`, `AI-START-HERE.md`, `PROJECT-COMPLETION-PLAN.md`, `OWNER-ACTIONS.md`, T20/soak records, deleting untracked files, source/code/test changes, host actions, signing, release assembly, and issue-tracker operations.
- **Contract/ABI impact:** none.
- **Authority impact:** none; product remains detection-only / observe-only.
- **State impact:** none to product/runtime/host. This document is an audit record, not an operational state change.
- **Test/evidence impact:** no tests were run for the phase audit itself. The required `python tools/truth.py verify` was run immediately before this record and returned `TRUTH_VALID`; that verifies repository truth stamps/ancestry/source cleanliness, not semantic truth of every phase claim.

## Snapshot and method

At audit snapshot: records HEAD `1d769a740e9dd843fa3980d0f4874e02b13e9c81`; branch `codex/project-completion`; last commit `1d769a7 docs: record phase6 preflight audit state`; 5,547 tracked files; build source `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`. `git status --short` showed only the two pre-existing untracked paths listed above. `python tools/truth.py verify` reported `TRUTH_VALID`: source ancestry, source paths, source worktree and all named machine-map/manifest stamps passed. The verifier does not validate that phase prose, host state, or every map edge is semantically complete.

The Phase 0–9 audit was read-only and performed as ten phase-specific audit units with a synthesis pass. Existing reports whose build-source identity differs from `86b4d2a` are treated as **HISTORICAL** for current-source qualification, even when the relevant code appears unchanged. Records-only HEAD movement does not change build source under ADR-0008.

## Current disposition

**Global release state: NOT SHIPPABLE.** No current-source Windows E5 qualification, owner-trusted release signature, or exact-current-candidate 24-hour soak has been proven. Phase labels below distinguish recorded subgate results from full gate completion; they do not change official gate files.

| Phase | Evidence-based disposition | Proven scope (not an upgrade) | Blocking criteria / owner boundary |
|---|---|---|---|
| 0 — Candidate protection | **DOCUMENTARY CONFLICT; live host/window state UNKNOWN; HOLD host actions** | Owner record `SOAK-VOID-20261211.md` says the distinct `0954086` / signed-tree `e19456e` window was terminated by owner authorization and is VOID, not PASS. Older current-facing text names `a03cc3f`; T20/other window records also refer to a `b3a08d0` window. | Reconcile records and establish actual live host/task/monitor/candidate state through authorized owner procedure. Do not install/load, restart services/drivers, alter schedules, or infer host state from text. Phase 0 does not block repository-only work. |
| 1 — Census / truth | **RECORDED census PASS; full current-source gate NOT independently re-proven by this audit** | Current maps carry `86b4d2a`; `truth.py verify` passed. Older closeout records report component, edge, lifecycle, operator and Brain/contract subgates. | Explicit closeout is stamped `ef7a868`; cited reachability/operator artifacts include `8396bf0` and `d775b4f`. Those are historical. Need a current-source semantic census/closeout and reconciled status wording; Windows proof remains Phase 6. |
| 2 — Forensic integrity | **Repository integrity/privacy and FileSink rotation subgates recorded PASS at E2/E3; full current-source gate NOT proven** | Historical reports describe redaction/payload manifest, tamper/chain refusal, replay separation, pagination/readback/operator contract, and diagnostic FileSink rotation. These are repository-level claims only. | Closeout evidence includes `36b9339` and rotation evidence `fe3595c`, older than `86b4d2a`; closeout has inconsistent rotation wording/source stamps. Need current-source end-to-end event→identity/policy/runtime generation→receipt→persistence/restart/read→verify/replay/audit→CLI/dashboard evidence. Windows file persistence remains E5 in Phase 6. |
| 3 — Multi-language integration | **Repository source-parity subgate PASS at E2; complete Phase 3 OPEN / NOT PROVEN** | Current maps declare FFI-001/002/003; legacy workstream FFI-004 is explicitly aliased to `POLICY-IR-OPTIONAL-001` (optional JSON artifact/mirror, not a direct FFI). Current Python source-parity checks, Zig policy-plane assertions, and TS contract tests pass; EVT-012 remains historical. CONTRACT-10 and CONTRACT-11 limits remain explicit. | Current Windows DLL export/load, real ABI harness, transport reconnect, duplicate/replay, shutdown race and error-path evidence are still missing. No Windows E5 or end-to-end policy-runtime integration is inferred. |
| 4 — Reliability/security/lifecycle | **OPEN / NOT PASS; STOP-THE-LINE follow-up required before source work** | Current source contains named-pipe client impersonation and token-derived elevated/non-elevated roles; a focused identity/capture/dashboard test slice was reported as 85 passed with isolated pytest basetemp in the preceding session. These are source/test observations, not host security or lifecycle qualification. | Historical 530-test result is tied to `b3a08d0`; phase record itself says the no-unresolved-STOP-THE-LINE criterion is unmet. A current regression record reports shutdown did not finish within 90 seconds and pipe ownership persisted. Current pipe DACL grants `GA` to `AU`, with mutation controls relying on role gates; least-privilege/SID/integrity/revert behavior needs review and Windows qualification. Do not patch lifecycle code until the stop-timeout/pipe-owner issue is tracked and the exact failure is understood. |
| 5 — Operator surfaces/dashboard | **PARTIAL; full current-source gate NOT PROVEN** | Current source/API and test contracts exist; historical 110-test operator result covers route/CSRF/role/capability/CLI projections at its recorded source. | The 110 tests are tied to `b3a08d0`. Current-source end-to-end workflow agreement, provenance/freshness/permission/degraded-state coverage, browser-origin/CSRF runtime proof and accessibility/visual review are not demonstrated. Issue #65 remains open for browser proof. |
| 6 — Windows qualification | **PARTIAL / NOT PROVEN; no current-source E5 matrix PASS** | Current-source preflight records canonical component builds and candidate preparation; local test-signed driver outputs are not owner-trusted release signatures. A bundle's listed-file hashes reportedly matched its manifest. | No clean-host install, current-source installed hash set, service/driver/DLL load/unload, real sensor ingress, permissions negatives, forensic rotation, stop/restart, upgrade/rollback/uninstall, or complete raw E5 matrix. Preflight says no install and shell `ADMIN=False`. Requires explicit authorized, non-overlapping elevated Windows window and raw artifacts. |
| 7 — Release engineering/signing | **BLOCKED / NOT MET; NOT SHIPPABLE** | Existing bundle's ten listed artifact hashes reportedly match its manifest; that proves only listed-file correspondence. | No owner-trusted signature for `86b4d2a`, complete signed inventory, SBOM/provenance tied to exact bytes, reproducible rebuild, fresh-checkout verification, clean tree, CI result, or install lifecycle. Owner-held key stays outside repo/chat; Phase 6 is a prerequisite. |
| 8 — Exact-candidate soak | **OPEN / NOT PASS** | Older PASS/FAIL/VOID records apply only to their named bundles. T20 records component/truth/evidence-debt subgates PASS but release signature, clean-host E5 and soak remain OPEN. | No current-source exact signed installed candidate or 24-hour pass artifact with verified duration, stable generation, matching hashes and zero budget violations. Prior candidate/window records conflict and require owner reconciliation; Phase 6/7 must pass first. |
| 9 — Post-release readiness | **BLOCKED by Phase 8** | Runbook index and readiness checklist exist. | No coherent same-lineage release documentation/archive, support/export and backup/recovery set, final platform matrix, fresh-checkout handoff rehearsal or post-release owner proof. Documentation presence is not rehearsal/completion. |

## Identity & Access / Segmentation review

The currently inspected `CONTROL-001` path is operator client → JSON named pipe → impersonated Windows client token → role derivation → per-command authorization → mutation postcondition/audit. The JSON request does not supply its own role. Current `getClientRole` uses `ImpersonateNamedPipeClient`, reads token elevation, and defers `RevertToSelf`; failed impersonation/token query denies the request. Mutation commands require the privileged role per the cited protocol assertions. These are code-level properties only; Windows token/ACL behavior was not exercised in this audit.

The pipe DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)` grants authenticated users pipe access; the implementation comment says read/operate access is intentionally broad and mutations are role-gated. This creates an explicit segmentation question: whether authenticated-user reachability is acceptable for every read/operate command, and whether elevation-only roles are sufficient versus a dedicated group/SID or integrity boundary. Do not describe the DACL as least-privilege without a threat-model decision and negative tests. Preserve the no-host-effect authority invariant: PEP and adapter/driver presence do not authorize production host mutation.

The capture selector path has recorded identity resolution before overlap checks and negative tests for ambiguous selectors/duplicate capture. The recent focused four-file test run reported 85 passed using a fresh isolated basetemp; this supports a repository test slice, not real Npcap visibility, adapter ACLs, VLAN/QinQ/IPv6 coverage, or Windows E5.

## STOP-THE-LINE findings and safe next sequence

1. **Do not edit source yet.** The current-facing records conflict on which exact soak candidate/window is active/closed, and phase summaries conflict with detailed gate evidence/source provenance. `AGENTS.md` marks contradictory source-of-truth documents as STOP-THE-LINE. Record/track the conflict and obtain owner/records authority on live operational state; do not resolve it by inference or editing protected T20/soak files.
2. **Track the shutdown failure before implementation.** The reported 90-second non-stop and retained named-pipe ownership is a lifecycle/deadlock-or-blocking-I/O risk. The project rule requires a tracked issue and diagnosis before any fix. No source patch or host reproduction was performed in this transaction.
   - Tracking: [#71 — phase and soak-window record reconciliation](https://github.com/Supertee003/NIDs_Windows/issues/71) and [#72 — daemon shutdown timeout/control-pipe diagnosis](https://github.com/Supertee003/NIDs_Windows/issues/72); both were verified OPEN after creation.
3. Once those governance blockers are tracked/resolved, continue repository-only in narrow, dependency-aware vertical slices: (a) current-source Phase 1 census evidence and status provenance; (b) Phase 2 single deterministic current-source forensic trace; (c) remaining Phase 3 vectors and Windows ABI harness; (d) Phase 4 bounded shutdown/pipe recovery and security tests only after diagnosis; (e) Phase 5 workflow/provenance matrix and current-source tests.
4. Stop at the repository evidence boundary. E5 install/load/browser/permission/sensor/lifecycle proof, owner signing, exact candidate soak/finalization, and Phase 9 handoff require their authorized host/owner prerequisites and cannot be manufactured by repository notes or unit tests.

## Source identity and historical evidence rules

- Records HEAD at audit snapshot is `1d769a740e9dd843fa3980d0f4874e02b13e9c81`; build source is `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`.
- `analysis/current-head/PHASE-1-CLOSEOUT-20261210.md` is stamped `ef7a868`; `PHASE-2-CLOSEOUT-20261210.md` includes `36b9339`/`fe3595c`; `PHASE-GATES-20261209.md` is `b3a08d0`; prior Brain/browser/source test records include `d775b4f` or `78b61d3`. These are HISTORICAL for current-source direct proof.
- `PHASE-6-PREFLIGHT-20261211.md` reports build source `86b4d2a`, test-signed drivers and no install. Build preparation is not E5 and not the Phase 7 owner signature.
- `SOAK-VOID-20261211.md` closes only the named `0954086` window as VOID. It does not certify a current `86b4d2a` candidate or establish actual present host state. Older `a03cc3f` and `b3a08d0` windows remain candidate-specific; do not transfer their outcomes.
- Untracked `.tmp/` and the current bundle directory are not evidence of deployment or clean-tree status. Their ownership was not determined; do not delete them without authorization.

## Completion record

- **Files changed:** this report only (records-only); post-write `truth.py verify` returned `TRUTH_VALID`, and final status showed this report plus the two pre-existing untracked paths.
- **Old flow → new flow:** no runtime flow changed; conflicting gate/provenance claims are explicitly separated into recorded subgate vs full current-source/host gate dispositions.
- **Invariant:** no phase is promoted beyond evidence tied to its source and E-level; no host/owner operation is implied; release remains `NOT_SHIPPABLE`.
- **Build/test result:** no build or tests run for this report; pre-change `python tools/truth.py verify` = `TRUTH_VALID`.
- **Windows result:** none; no host operation.
- **Evidence level:** E1 documentary inspection for phase-by-phase claims; repository truth-stamp check passed. No runtime/E5 evidence created.
- **Evidence artifact:** this file and cited records; exact raw current-source runtime proof remains outstanding as listed above.
- **Rollback:** remove/revert this new records-only file as a unit if superseded; do not alter the cited owner records.
- **Remaining risk:** documentary phase/candidate conflicts, current-source semantic proof debt, shutdown risk, and owner/host-only gates remain open.
- **Open blockers:** Phase 0 live-state reconciliation; stop-line lifecycle issue tracking/diagnosis; current-source Phase 1–5 proof gaps; Phase 6 authorized Windows E5; Phase 7 owner signing; Phase 8 exact-candidate soak; Phase 9 post-release handoff.
- **Completion gate:** this audit/reconciliation record is complete only as a disposition. It does **not** close any project phase and does **not** change release status.
