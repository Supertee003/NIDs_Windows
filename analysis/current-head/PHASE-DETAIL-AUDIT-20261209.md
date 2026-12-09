# Phase-by-phase detail audit — 2026-12-09

**Build source under audit:** `0954086` (before this audit's own edits).
**Method:** read each phase's exit gate in
[`docs/PROJECT-COMPLETION-PLAN.md`](../../docs/PROJECT-COMPLETION-PLAN.md), then
check the artifact the gate names — file, test, binary, host record — and write
down what is actually there. A PASS at a lower level is written as the level it
has. Nothing here upgrades a claim.

The earlier summary said "Phases 1–5 PASS, 6 partial, 7 blocked". This audit
found that sentence too coarse in both directions: some PASS rows have exit
items with no test at all, and one real Phase 7 defect was found and fixed.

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
| Driver test-sign, install, load | done today: `C1CFA83D…` in `System32\drivers`, both services RUNNING | None |
| Load/unload cycle, callback rundown | not run | **Open** |
| Install/upgrade/rollback/uninstall | install done on the live host | **Upgrade, rollback, uninstall and clean-host install open** |
| Golden path through production ingress | `tests/e2e`, `tests/integration` at E2/E4 | **No E5 golden-path row for this bundle** |
| E2–E5 rows per capability | — | **No capability×level table exists**; this is the phase's own missing artifact |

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

Armed at `2026-12-09T16:14:27` for the installed `0954086` bundle: baseline at
zero, monitor task every 20 minutes, host sleep disabled, first pass
`IN_PROGRESS`. The prior window is void (host suspend, 4,870 ring drops) and is
recorded as such. Nothing here is a PASS.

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
