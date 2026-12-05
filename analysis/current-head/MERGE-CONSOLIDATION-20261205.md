# MERGE-CONSOLIDATION-20261205 — one line for `main`

**Merge commit:** `b59d31c628839da81e83cc82554e70c0556ac9ec`
**Parents:** `ac01fbf` (`main`, records at source `29ca6cd`) + `85b24b5` (`integration/logpath-on-codex`, source `c6a8415`)
**Records commit:** `3fbb302` (truth maps at source `b59d31c`)
**Evidence level proved for this tree:** E2 (build + unit tests). **Not deployed, not soaked.**

---

## 1. Why the merge was main-authoritative

`main` is the superset of the source fixes. Before resolving, these symbols were
checked on both sides of the conflict:

| Symbol / file | `main` | codex line |
|---|---|---|
| `g_fim_self_filtered` (`src/pipeline/runtime_state.zig`) | present | present |
| `shed_attribution` + `nose_pace_waits` in `queue.stats` | present | absent |
| `alert_log.zig` + `ALERT_PATH_JSON` | present | absent |
| `g_pipeline_processing_errors` | present | absent |
| absolute `D:\AEGIS\logs` + 100 MB × 7 rotation (`src/core/log_paths.zig`, `src/forensic/forensic_log.zig`) | present | present (cherry-picked `87a038b`/`8092685`) |
| `BOOT-ID-001` (`boot_id`, `boot_started_ms`, `uptime_ms`) | absent | present |

So every conflicted source/test/doc path took `main`, and the only codex-only
surface (`BOOT-ID-001`) was re-applied **additively**.

## 2. Resolution matrix (35 conflicted paths)

| Group | Files | Resolution |
|---|---|---|
| Truth + gate records | `AGENTS.md`, `AI_CONTEXT.md`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `FLOW_MAP.json`, `SYSTEM_MAP.json`, `build_manifest.json`, `build_truth.json`, `ci_coverage.json`, `inventory.json`, `reference_map.json`, `runtime_manifest.json`, `PHASE_0_TRUTH_REBUILD_REPORT.json`, `docs/gates/*`, `docs/DETECTION_VALIDATION.md`, `docs/runbooks/RB-020-observability-manual.md` | `main` (then rebuilt by `tools/rebuild_truth.py` at `b59d31c`) |
| Runtime source | `src/capture/source_arbiter.zig`, `src/capture/wfp_telemetry.zig`, `src/core/log_paths.zig`, `src/forensic/forensic_log.zig`, `src/pipeline/event_processor.zig` | `main` |
| Native header | `drivers/wfp_callout/aegis_wfp.h` | `main` |
| Tests | `tests/release/test_ci_gates.py`, `tests/release/test_historical_closures.py`, `tests/tools/test_web_dashboard.py`, `tests/wfp/*` | `main` |
| Control surface | `src/control/handler_registry.zig`, `src/control/state_machine.zig`, `src/pipeline/runtime_state.zig` | `main` + `BOOT-ID-001` re-applied |
| Evidence ledger | `EVIDENCE_INDEX.json` | union by `id`, `main` kept on collision, 17 codex-only records added (397 + 17 = 414 at merge time) |

`BOOT-ID-001` re-application:

- `src/pipeline/runtime_state.zig`: `g_boot_id`, `g_boot_started_ms`,
  `initBootIdentity()`, `bootId()`, `bootStartedMs()`, `uptimeMs()`,
  `counterDelta()` + a unit test.
- `src/control/handler_registry.zig`: `boot_id`/`boot_started_ms`/`uptime_ms`
  added to the `queue.stats` payload; a `provenance` object added to
  `metrics.snapshot` (additive keys only).
- `src/control/state_machine.zig`: resolved to `main`; the boot identity is
  carried by the two files above.

## 3. What was verified

| Check | Result |
|---|---|
| `zig build -Doptimize=ReleaseSafe` at `b59d31c` | exit 0 |
| `zig build test` at `b59d31c` | 3,399 passed / 11 skipped / 0 failed (exit 0) |
| `python tools/truth.py verify` at `b59d31c` | `TRUTH_VALID` |
| `python scripts/check_summary.py` | `SUMMARY_VALID` |
| `pytest tests/release/test_evidence_index_valid.py tests/security/test_evidence_index_integrity.py tests/release/test_known_gap_status.py tests/release/test_release_board.py tests/release/test_truth_source_commit.py tests/security/test_scope_ratchet.py` | 52 passed |

## 4. What was NOT verified at `b59d31c`

- **Not deployed.** The host runs the integration build
  (`C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe`, sha256 `9F7D2351…`,
  source `c6a8415`), which is about **3.7 k source lines behind** this tree
  (`git diff --stat c6a8415 b59d31c -- src/` = 3,702 insertions / 346 deletions
  across 34 files).
- **No soak window** at `b59d31c`. The window open since 2026-12-05T20:07:51 is
  evidence for `c6a8415` only.
- `cargo build --release`, the cmake C adapter build and `go build` were not
  re-run at `b59d31c`; they were last run at `c6a8415`.
- No release signature, no driver/HLK qualification, no kernel-IDS
  qualification.

## 5. Gate status after the merge

`docs/gates/T20_100pct_audit.json` (taken from `main`) still reports
**5/6, `soak_24h` OPEN**. Nothing in this merge changes a threshold, loss
budget, waiver or verdict. `soak_24h` can only close on a 24 h zero-loss window
measured at the build source that ships.

## 6. Residual risk of the consolidation itself

- The resolution rules are documented above and reproducible with
  `git diff c6a8415 b59d31c -- <path>`.
- The largest single-branch deltas are `src/control/state_machine.zig` (+345),
  `src/pipeline/runtime_state.zig` (+379), `src/forensic/alert_log.zig` (+316)
  and `src/control/handler_registry.zig` (+298), all of which come from `main`.
- The merged tree must pass the full build matrix (Zig + Rust + C + Go) and a
  host window before any release claim.
