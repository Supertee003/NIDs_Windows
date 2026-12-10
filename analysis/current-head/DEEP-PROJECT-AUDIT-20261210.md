# AEGIS NIDS Windows — current-head deep project audit

**Audit date:** 2026-12-10  
**Records HEAD:** `ef7a868c0e749e7aaf060bd6fc7a9b1180f1c52b`  
**Branch:** `codex/project-completion`  
**Audit scope:** repository source, build/test configuration, machine truth, phase gates, release records, evidence pointers, and non-host verification.  
**Host boundary:** no service, driver, installed bundle, scheduled task, or active soak candidate was changed.

## Executive finding

The repository is not release-ready. The current source contains a real Nose BPF fix, but the project truth layer has not been rebaselined to that source. `python tools/truth.py verify` reports `TRUTH_INVALID` because every canonical machine map and the generated AI context still carries the older build source `b3a08d0`, while the current source/build commit is `ef7a868`.

The project has useful source-level evidence. Go Nose tests, the Zig suite, Rust PEP tests, TypeScript policy checks, documentation checks, and the release-board unit test ran successfully in the audit. These results do not close Windows qualification, signing, or soak. The final-regression record is currently unreliable as a gate because its generated output contains stale paths and live subsystem failures; the in-progress dirty change to `tools/final_regression.py` is directionally correct but has not been committed, re-run, or used to rebaseline the record.

A second stop-line finding is a contradictory release record. `release/release-status.json` contains `status: shipped` and an old six-of-six qualification object, while the same file also says `production_qualified: false`, `current_source_status: repository_development_in_progress_not_requalified`, `current_head_board.shippable: false`, and `current_head_board.gates_passed: 5/6`. The human phase records correctly say **NOT SHIPPABLE**. The release status file must be reconciled before any release claim is trusted.

## Snapshot and ownership boundary

The working tree was already dirty before this audit. The pre-existing changes are:

- `PHASE_0_TRUTH_REBUILD_REPORT.json`
- `docs/SECURITY_THREAT_MODEL.md`
- `docs/gates/T20_100pct_audit.json`
- `docs/gates/T20_100pct_audit.md`
- `docs/gates/T20_final_regression.json`
- `docs/gates/T20_final_regression.md`
- `docs/testing/HOST_LIVE_DIAGNOSIS.md`
- `inventory.json`
- `reference_map.json`
- `runtime_manifest.json`
- `tools/final_regression.py`
- `tools/release_candidate.py`
- `docs/gates/T20_golden_path_evidence/bc6e126/` (untracked)

These paths were not reset, overwritten, staged, or folded into this audit. The only new file created by this transaction is this report.

The required repository hygiene checks found no tracked executable/build/cache/runtime-state violations, no tracked root `lib.rs`, and no `git diff --check` whitespace errors. Git emitted only line-ending warnings for existing dirty files.

## Source truth and map freshness

| Truth item | Current result | Meaning |
|---|---|---|
| Records HEAD | `ef7a868` | Live records tip |
| Build source | `ef7a868` | Last commit touching source/build paths |
| Source ancestry | PASS | Current source is an ancestor of HEAD |
| Source worktree | PASS | Source paths are clean relative to HEAD |
| Machine maps | STALE | `SYSTEM_MAP`, `FLOW_MAP`, `AUTHORITY_MAP`, `CONTRACT_MAP`, `EVIDENCE_INDEX`, `build_truth`, and `runtime_manifest` still carry `b3a08d0` |
| Generated manifests | STALE | `build_manifest`, `inventory`, and `reference_map` do not match the current source identity |
| AI context | STALE | `AI_CONTEXT.md` still advertises the older source identity |
| Truth gate | FAIL | `python tools/truth.py verify` returns `TRUTH_INVALID` |

The current source commit `ef7a868` changes `nose/capture.go` and adds a regression test. The fix changes the BPF expression from a leading `vlan` form to an untagged-first form with explicit nested inner-IP checks. This is a Ring 1 acquisition change and therefore owes a same-patch map, contract, build, and evidence rebaseline.

## Verification executed at current source

| Area | Command | Result | Evidence level |
|---|---|---|---|
| Go Nose | `cd nose; go test ./...` | PASS | E2 source/component |
| Zig runtime | `zig build test` | PASS | E2 source/component |
| Rust PEP | `cargo test --manifest-path Cargo.toml --lib` | 53 passed, 1 ignored | E2 source/component |
| TypeScript policy | `npm run typecheck` and `npm run test:all` | typecheck PASS; 82 tests PASS | E2 source/component |
| Documentation | `python scripts/doc_checker.py` | 23/23 PASS | E1/E2 static |
| Release board test | `python -m pytest tests/release/test_release_board.py -q` | 27 PASS | E2 static |
| Summary checker | `python scripts/check_summary.py` | `SUMMARY_VALID`; 460 evidence entries, 288 known gaps | E1 bookkeeping |
| Python operator/import subset | `pytest tests/brain/test_import_hygiene.py tests/runtime/test_operator_contracts.py tests/tools/test_web_dashboard.py -q` | tests passed, but pytest cleanup ended with Windows `PermissionError` on a temp path | E2 with environment failure |
| Final regression record | `python tools/final_regression.py --help` | reports `REG NEG FAIL`; multiple rows fail | Not a release pass |

The Python cleanup error is an environment/test-harness failure after the tests completed, not evidence of a product assertion failure. It still prevents that invocation from being recorded as a clean PASS until the temp-directory ownership/cleanup issue is isolated and rerun.

The final-regression output has two separate problems. Its generated record had old `core/*.zig` targets that do not exist in the current source layout. The dirty implementation now maps targets to `src/**` and shares the canonical `zig build test`, but its current run still reports failures in `tests/runtime`, `tests/wfp`, `tests/security`, `tests/release`, and the golden-path target. No phase or release gate should consume the old generated record as proof.

## Phase 1–9 disposition

| Phase | Honest current state | Evidence boundary | Blocking work |
|---|---|---|---|
| 0 — protect candidate | ACTIVE GUARDRAIL | Host state is protected by owner instructions | Do not install, reload, replace, or qualify another bundle during the active window |
| 1 — census | PASS at recorded census level, but current maps are stale | Prior census was tied to `b3a08d0`; current source changed afterward | Rebuild maps and re-run map/evidence consistency against `ef7a868`; classify the Nose BPF slice |
| 2 — forensic integrity | PASS for the recorded E2/E3 integrity slice; partial against full exit text | Hash chain, tamper refusal, replay, pagination, and ring tests exist | Product-path redaction/privacy and file-sink rotation proof remain open; current-source rebaseline required |
| 3 — multi-language integration | PASS at source/vector/build level; Windows transport remains open | Go, Zig, Rust, TypeScript source checks pass in this audit | Current-source ABI/transport record, native DLL load/unload, pipe reconnect, and signed-driver integration remain open |
| 4 — reliability/security/lifecycle | Source-level evidence exists; exit wording is not fully satisfied | Reliability/security suites and fault matrix are recorded | Driver unload/rundown, real disk-full, host recovery, secret/dependency checks, and unresolved stop-line closure remain open |
| 5 — operator surfaces | Source/API tests pass; browser proof remains open | 27 release-board tests and operator/web suites were run; no browser screen proof was produced | Issue #65 browser workflow proof and current-source operator rebaseline remain open |
| 6 — Windows qualification | PARTIAL / NOT_PROVEN for full current-source E5 | Current source was not installed or loaded by this audit | Driver load/unload, callback rundown, clean install, upgrade, rollback, uninstall, and current-source golden path |
| 7 — release engineering | BLOCKED / NOT SHIPPABLE | Existing signed identities cover older sources; owner key is outside the repo | Rebuild one current candidate, generate SBOM/provenance, verify all shipped bytes, and obtain owner-authorized signature |
| 8 — final soak | NOT STARTED for the final candidate | Existing windows belong to other bundles or failed windows | Run one untouched 24-hour window only after Phase 7 closes |
| 9 — operational readiness | NOT STARTED | Documentation exists, but end-to-end operator handoff is not demonstrated | Prove install, health, detection, forensic verification, recovery, upgrade/rollback, and support boundaries |

Phase 1–5 labels in the existing gate record are source-level dispositions. They are not current release qualification because the source moved to `ef7a868` and the truth maps were not rebuilt.

## Evidence debt and pointer quality

`EVIDENCE_INDEX.json` currently contains 460 evidence entries and 288 known gaps. The summary checker reports 317 entries with artifact pointers, 263 resolvable pointers, and 54 unresolvable artifact pointers. Some unresolvable pointers are explicitly historical. Others point to missing current or recent host artifacts, including entries associated with the 2026-12-09 redeploy and drain-cadence work.

This does not invalidate every historical record. It does mean the evidence index needs a source-bound reconciliation pass before it can support a current release claim. Historical entries should remain labeled historical. Current-source entries must point to artifacts that exist, have a digest, and identify the exact source/build they qualify.

## Release truth contradiction

`release/release-status.json` is internally inconsistent:

- `status` is `shipped`.
- `production_qualified` is `false`.
- `current_source_status` is `repository_development_in_progress_not_requalified`.
- `current_head_board.shippable` is `false`.
- `current_head_board.gates_passed` is `5/6`.
- The top-level `current_build_source` is `b3a08d0`, while the repository source is `ef7a868`.
- The immutable release identity points to signed candidate `466a226` and source `a53eda8`.

The canonical human-facing disposition is **NOT SHIPPABLE** until the status object is corrected and reverified. This is a source-of-truth contradiction and must be resolved before packaging or signing work is accepted.

## Ordered next work

### Transaction A — current-head truth rebaseline

Rebuild `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`, `build_truth.json`, `runtime_manifest.json`, `build_manifest.json`, `inventory.json`, `reference_map.json`, and `AI_CONTEXT.md` from `ef7a868`. Preserve owner-maintained soak/T20 files and review the pre-existing dirty changes before accepting generated output. Run `python tools/truth.py verify`, `python scripts/check_summary.py`, and the map/document tests.

**Completion condition:** all generated artifacts carry `ef7a868`; source paths are clean; current-source evidence explicitly records BPF-OFFSET-001; no protected file is changed without owner authorization.

### Transaction B — final-regression repair and rerun

Review the dirty `tools/final_regression.py` change as a standalone patch. Fix remaining test-runner and result-normalization defects rather than masking failures. Run each failing target independently so the report records the actual failing assertion, environment blockage, or no-test collection result. Regenerate `docs/gates/T20_final_regression.json` and `.md` only after the result schema is correct.

**Completion condition:** the report has no nonexistent source paths, no success inferred from a shared unrelated suite, and each failure carries a reproducible command and disposition.

### Transaction C — release-status contradiction

Reconcile `release/release-status.json` with the current source and the canonical plan. Keep historical immutable release identity data, but make the live status unambiguously `NOT SHIPPABLE`, source-bound to `ef7a868`, and explicit about open Windows E5, signature, and soak gates.

**Completion condition:** release-board tests, truth verification, and human gate documents agree on one live status.

### Transaction D — Phase 6 preparation, repository-only

Prepare a current-source capability matrix and clean-host procedure for the owner-authorized window. Include driver load/unload/rundown, native DLL load/unload, Nose named-pipe reconnect, golden path, clean install, upgrade, rollback, uninstall, and browser workflow proof. Do not execute host-mutating actions during the protected soak.

**Completion condition:** every Phase 6 row names command, artifact, source hash, binary digest, OS/build, privilege, expected result, and failure disposition.

### Transaction E — release and soak, owner-gated

After repository work is committed and Phase 6 rows pass, rebuild and package one candidate. Obtain the owner-held signature, verify from a fresh checkout, install the exact signed candidate, and run the final 24-hour soak. Phase 9 starts only after the release gate closes.

## Audit completion record

- **PATCH-ID:** `AUDIT-20261210-DEEP-PROJECT`
- **FLOW-ID:** `TRUTH-001 / RELEASE-GATE-001`
- **TARGET HEAD:** `ef7a868c0e749e7aaf060bd6fc7a9b1180f1c52b`
- **FILES CHANGED BY THIS AUDIT:** `analysis/current-head/DEEP-PROJECT-AUDIT-20261210.md`
- **OLD FLOW → NEW FLOW:** stale source maps and conflicting records → current-head audit with explicit source, evidence, and gate boundaries
- **INVARIANT:** no release claim may advance from stale maps, historical evidence, or a lower evidence level
- **BUILD RESULT:** no production build artifact was promoted; Zig, Go, Rust, and TypeScript repository checks passed as listed
- **TEST RESULT:** source checks mostly pass; final regression and clean Python session remain unresolved
- **WINDOWS RESULT:** no host-mutating qualification performed
- **EVIDENCE LEVEL:** E1 audit with E2 source verification; no new E5/E6/E7 claim
- **ROLLBACK:** delete this report only; no source, host, or protected evidence was changed
- **REMAINING RISK:** stale maps, contradictory release status, unresolved final-regression failures, missing evidence pointers, and open Phase 6–8 gates
- **OPEN BLOCKERS:** current-source rebaseline, final regression, live release status correction, owner-authorized Phase 6 window, owner-held signature, final soak
- **COMPLETION GATE:** audit complete; project completion gate remains OPEN

## Source register

- `docs/PROJECT-COMPLETION-PLAN.md`
- `docs/AI-START-HERE.md`
- `docs/OWNER-ACTIONS.md`
- `docs/gates/PHASE-GATES-20261209.md`
- `analysis/current-head/PHASE-DETAIL-AUDIT-20261209.md`
- `release/release-status.json`
- `tools/truth.py`
- `tools/final_regression.py`
- `nose/capture.go`
- `nose/capture_visibility_test.go`
