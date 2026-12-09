# Phase-by-phase detail audit — 2026-12-09

**Build source under audit:** `b3a08d0` (records `5be4b51`). Rows that were read
at an earlier source keep that source in their text.
**Method:** read each phase's exit gate in
[`docs/PROJECT-COMPLETION-PLAN.md`](../../docs/PROJECT-COMPLETION-PLAN.md), then
check the artifact the gate names — file, test, binary, host record — and write
down what is actually there. A PASS at a lower level is written as the level it
has. Nothing here upgrades a claim.

The earlier summary said "Phases 1–5 PASS, 6 partial, 7 blocked". This audit
found that sentence too coarse in both directions: some PASS rows have exit
items with no test at all, and one real Phase 7 defect was found and fixed.

## Status summary at `b3a08d0`

| Phase | Status | Level proven | What still keeps it from a clean PASS |
|---|---|---|---|
| 1 Census | **PASS** (source) | E2 | Browser-origin proof (#65) and Windows lifecycle rows are Phase 6 |
| 2 Forensic integrity | **PASS / PARTIAL** | E2/E3 | Retention is bounded; **redaction is not implemented** in any product path |
| 3 Multi-language integration | **PASS / OPEN edges** | E2/E3 | CONTRACT-10 (minifilter ring) and CONTRACT-12 (ETW helper) are unversioned; CONTRACT-13 unfrozen |
| 4 Reliability / security / lifecycle | **PASS / OPEN items** | E2 | #50 signed kernel load/unload and #65 browser proof are open; no secrets/dependency test by name |
| 5 Operator surfaces | **PASS** (source) | E2 | No screen was viewed; #65 covers only the browser proof |
| 6 Verification / Windows | **PARTIAL** | E3/E4 | No load/unload cycle, no upgrade/rollback/uninstall, no installed-bundle E5 golden path |
| 7 Release engineering | **BLOCKED** | E1 | Current tree is signed by an unrecorded key; `release_signature` OPEN (see `BOARD-INTEGRITY-20261209.md`) |
| 8 Final soak | **IN PROGRESS** | — | `b3a08d0` window armed 2026-12-09T17:41:08; no PASS yet |
| 9 Operational readiness | **OPEN** | E1 | Depends on Phase 7 install/upgrade/rollback/uninstall rows |

Two board inputs that looked green were not, and are recorded in
[`BOARD-INTEGRITY-20261209.md`](BOARD-INTEGRITY-20261209.md): `clean_host_e5`
cited a preflight for different bytes, and `release_signature` was generated
with a locally created key that is not a recorded owner anchor.

## Phase 1 — census

| Requirement | What exists | Gap |
|---|---|---|
| Machine maps and a human ledger agree | `SYSTEM_MAP` 15 components, `FLOW_MAP` 17 directed edges, `COMPONENT_MATRIX` as the readable view; Phase 1 closeout rows all PASS | None found |
| Every edge has a contract and an owner | `CONTRACT_MAP.json` holds 13 contracts (01–13); lifecycle and failure census in `docs/runtime/COMPONENT-LIFECYCLE-CENSUS.md` | Edge→contract coverage is asserted by tests, not by a mechanical join of the two maps |
| Duplicate/legacy surfaces classified | Bridge/Mouth/Shield/aggregator dispositions recorded; aggregator purge retired | None found |
| No contradictory architecture claim remains | **Failed at read time.** `AI_CONTEXT.md` (2 places) and `docs/runtime/COMPONENT_MATRIX.md` still said "Phase 1 remains OPEN / Phases 2–7 gated" while the gate record said PASS | Fixed here, and pinned by `tests/docs/test_phase_gate_consistency.py` |

Detail: the matrix header also still named build source `d775b4f` while the
project was at `0954086`. Fixed.

## Phase 2 — forensic integrity (FOR-001/002/003)

| Requirement | Evidence | Gap |
|---|---|---|
| Event → evidence integrity through persistence and retrieval | `tests/forensics` 31 tests: graph, pagination, payload filter, source space, replay | None |
| Malformed/tampered/truncated input fails closed | tamper and unverified-refusal cases in the same suite; `tests/runtime/test_evidence_log_contract.py` | None |
| Records link event, source identity, policy digest, runtime generation, trace | `analyse`/verify path pinned at E2 | Live Windows run is Phase 6 |
| Bounded storage and rotation | `forensic_log.zig` keeps `LOG_MAX_FILES = 7` and rotates at line 257; the in-memory ring is bounded and `test "ForensicRing wraps around"` proves the overwrite path at E2 | The file-sink rotation branch itself has no test; the ring wrap is the tested boundary |
| Retention, export/import, privacy/redaction | export/import and replay are covered (`tests/forensics`, 31 tests; `test_t12_forensics_replay.py`) | **Redaction does not exist in the product path.** `grep -rn redact src/` hits only `src/tests/proofs/compliance_proof.zig` and `forensic_replay_proof.zig`; no forensic, export or CLI path applies it. Phase 2's "privacy/redaction behavior" is therefore unproven **and unimplemented** |

So Phase 2 is PASS for the integrity slice, and **not proven** for the
retention/redaction/rotation items its own exit gate lists. The gate row should
say so.

## Phase 3 — multi-language integration (FFI-001/002/003/004)

| Requirement | Evidence | Gap |
|---|---|---|
| Canonical event, pipe, C ABI, PEP ABI, control protocol | `tests/contracts` 82 tests, `tests/pep` 11, layout tests for the PEP ABI and the C++ wire codec | None |
| Brain advisory protocol frozen and versioned | CONTRACT-11 v2, explicit `v`, shared vectors `shared/vectors/brain_sensor_v2.json`, strict refusal both sides | None |
| Every declared transport versioned | CONTRACT-10 (minifilter ring) says "legacy unversioned layout; versioning and lifecycle closure remain open"; CONTRACT-12 (ETW helper) says "private unversioned helper ABI"; CONTRACT-13 unfrozen | **Three contracts on live paths are still unversioned or unfrozen** |
| Real ABI harness on Windows | builds on this host; DLLs load in the installed service | No standalone harness row that loads, calls and unloads each DLL |

Phase 3 PASS holds for the versioned edges and the build; the unversioned
minifilter ring and ETW helper are exactly the edges a release should not
freeze-late. Recorded, not fixed.

## Phase 4 — reliability, security, lifecycle

| Requirement | Evidence | Gap |
|---|---|---|
| Fault classes have an invariant and a recovery path | `tests/reliability/test_t15_reliability_config.py` enumerates process_crash, disk_full, pipe_broken, driver_unloaded, stage_timeout, oom, corrupted_input, clock_skew (11 tests) | The matrix is a declared list inside one file; queue saturation is covered elsewhere (`tests/runtime`, 324) |
| Permissions, client auth, safe defaults | `tests/security` 487 tests | None |
| Secret handling, dependency integrity | not located by name | **No test named for secrets or dependency integrity** |
| No unresolved STOP-THE-LINE issue | #50 (signed load/unload) and #65 (browser CSRF proof) are still open | **Exit gate not met as written** |

Phase 4 is PASS for the source-level invariants it does test; it cannot be
"no unresolved STOP-THE-LINE issue" while #50 and #65 are open.

## Phase 5 — operator surfaces

| Requirement | Evidence | Gap |
|---|---|---|
| Routes, roles, CSRF guard, CLI projections | `tests/tools` + `tests/runtime/test_aegisctl.py` + `test_operator_contracts.py`, 110 tests | None |
| CLI and dashboards agree on canonical status | same suites compare against the canonical health projection | None |
| Workflow demonstrable end-to-end | `_mutation_refusal()` enforces the console header, same-origin `Origin`, non-cross-site `Sec-Fetch-Site` and strict JSON; `tests/tools/test_web_dashboard.py:578-593` pins all three refusals | **No screen was viewed.** #65 is open for the browser proof only - the source guard exists and is tested (an earlier note in this file said the guard was a candidate; that was wrong) |

## Phase 6 — verification and Windows qualification

| Requirement | Evidence | Gap |
|---|---|---|
| Components build on this host | both drivers (WDK), Rust PEP, CMake helpers, Go nose, Zig | None |
| Driver test-sign, install, load | installed and RUNNING on this host: `aegis_wfp.sys` `38EE33DE…`, `aegis_minifilter.sys` `5F4FDF3B…`; minifilter ring served by a reader that starts first | None for the load; unload/rundown still open below |
| Load/unload cycle, callback rundown | not run | **Open** |
| Install/upgrade/rollback/uninstall | install done on the live host | **Upgrade, rollback, uninstall and clean-host install open** |
| Golden path through production ingress | `tests/e2e`, `tests/integration` at E2/E4 | **No E5 golden-path row for this bundle** |
| E2–E5 rows per capability | `docs/gates/VER-MATRIX-20261209.md` gives one row per declared capability with the level actually reached (minifilter telemetry and network acquisition E5, detection/correlation E4, and so on) | The table exists; several rows still lack a host proof, which is the honest state, not a missing artifact |

## Phase 7 — release engineering

| Requirement | Evidence | Gap |
|---|---|---|
| Manifest, SBOM, hashes, provenance | `build_manifest.json`, `sbom.spdx.json` (709 packages), RC tree with its own `SBOM.json` | None |
| Sign with owner-held material | ed25519 key outside the repo, `signatures.json`, gate PASS | Key is new; it is not a CA-issued or long-lived production key |
| Every shipped byte matches the signed manifest | checked: 262/262 files match their `SHA256SUMS` line | — |
| Verification works from a fresh checkout with standard tools | `sha256sum -c SHA256SUMS` **failed** on all 262 lines: the file was written CRLF, so `\r` became part of the filename | **Found and fixed** in `tools/release_candidate.py` (`newline="\n"`); tree rebuilt and re-signed |
| Clean install, upgrade, rollback, uninstall verified | not run | **Open** |
| CI green | no CI run is recorded for this source | **Unknown** |

## Phase 8 — final soak

Two earlier windows on this host failed for a measured reason, not a flaky
counter: the minifilter reader drained about 226 rows/s because it slept 50 ms
after every empty pull, while the producer ran faster. The 4 MiB ring failed
after 4 s (host suspend, 4,870 drops) and the 16 MiB ring after 14 min (41,349
drops). `DRAIN-CADENCE-001` (`b3a08d0`) removes the ceiling: 5 ms while data is
arriving, 50 ms only after 20 empty pulls, and `interruptibleSleep` honours a
5 ms request.

The current window is `admin-evidence/e5-soak-20261209b/`, armed at
`2026-12-09T17:41:08` for the installed `b3a08d0` bundle (runtime `952E7285…`)
with the gate budgets `--loss-budget 0 --shed-budget 0`. Monitor task
`AegisSoakMonitor_20261209b` runs every 20 minutes; the last check read
`verdict=IN_PROGRESS` with every counter delta at 0. Nothing here is a PASS.
The two earlier windows are void and recorded as such.

## Phase 9 — operational readiness

15 runbooks (`docs/runbooks/RB-001…RB-015`) and `docs/operations/` exist. The
exit gate asks a new operator to install, validate, inspect a detection, verify
evidence, recover, upgrade/rollback and read the boundaries from the shipped
docs. That cannot be demonstrated before Phase 7's install/upgrade/rollback/
uninstall rows exist.

## What this audit changes

1. `AI_CONTEXT.md` and `docs/runtime/COMPONENT_MATRIX.md`: stale OPEN/PASS
   contradiction removed.
2. `tests/docs/test_phase_gate_consistency.py`: a PASS row in the gate record
   can no longer coexist with a live doc that calls the same phase OPEN.
3. `tools/release_candidate.py`: `SHA256SUMS` is written LF, so the signed
   checksum file verifies with a standard tool from any platform.
4. This page, so Phase 2/4/5/6/7 rows name the exit items they do not prove.
5. `tools/final_audit.py`: `clean_host_e5` now refuses a preflight that
   measured different bytes (`PREFLIGHT-FRESHNESS-001`, E2), so the gate is
   OPEN for `b3a08d0` until a current preflight exists.
6. `BOARD-INTEGRITY-20261209.md`: `release_signature` is OPEN under the recorded
   owner anchor because the newest trees are signed by an unrecorded key; the
   earlier PASS was a self-supplied anchor.
