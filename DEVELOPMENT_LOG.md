# DEVELOPMENT_LOG — AEGIS NIDS Windows

Continuity log of development rounds. Entries are factual records of work performed; historical source levels are labeled. Newest entries on top.

## 2026-12-19 — RING-DYNAMIC-001, Windows-Verified artifact rule, live soak failure record

**Source commit:** `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` (`fix(driver): dynamic chunked minifilter ring (RING-DYNAMIC-001)`)
**Tools/tests commit:** `c9632e5` (`fix(release): Windows-Verified requires recorded current-source host preflight`; source unchanged)
**Records:** this commit (truth maps, T20, release-status, continuity docs; read `git log` for the exact hash)

- Implemented `RING-DYNAMIC-001` in `drivers/minifilter/aegis_minifilter.h` and `aegis_minifilter_comm.c`: dynamic chain of 1024-record chunks under the existing file-scope spinlock; 16 MiB retained steady-state pool budget (35 chunks), 64 MiB hard ceiling (139 chunks / 142,336 records); spare chunks above the retained budget freed as backlog drains; true cap or non-paged pool exhaustion still increments `DroppedEvents`; `AEGIS_EVENT_RECORD` (472 B), `READ_EVENTS` and `GET_STATS` responses unchanged. Updated `aegis_minifilter.c` load log and doc comments in `src/capture/minifilter_reader.zig`; ADR-0010 amendment added.
- Added host E2 harness `tests/release/minifilter_ring_host_test.c` + `tests/release/minifilter_ring_stub/fltKernel.h` + `tests/release/test_minifilter_ring.py`: compiles the real storage functions with MSVC-compatible stub and passes 5 cases (basic FIFO/stats; 45,000-record resume-storm burst with zero drops; interleaved read/write recycle FIFO; 143,000-write hard cap with 142,336 accepted / 664 counted refused; allocation-failure counted drop). WDK syntax-only check in `tests/release/test_driver_sources.py` passes.
- Implemented recorded-artifact `Windows-Verified` rule in `tools/final_audit.py`: Part II no longer checks existence of ignored `build/x64/wfp/aegis_wfp.sys` or `build/x64/minifilter/aegis_minifilter.sys`; it reuses the strict clean-host preflight binding (PASS preflight with runtime/driver/installer hash binding to a deploy artifact from the current runtime source), fail-closed when absent/stale/unbound. Added 3 regression tests in `tests/release/test_release_board.py`.
- Verified: `python -X utf8 -m pytest tests/release/test_minifilter_ring.py tests/release/test_driver_sources.py tests/release/test_release_board.py tests/release/test_vr_truth.py -q` -> 55 passed; `python tools/rebuild_truth.py` -> `truth.py verify` TRUTH_VALID at source `73dfa91`; `scripts/doc_checker.py` 0 FAIL / 0 WARN.
- Live soak window `e5-soak-20261217-postboot` (deployed `02f1f19c` bundle from `9c7ff59`) is unchanged and remains FAILED/latched (no latch/budget change): latest recorded `check-20261219-141902.json` FAIL at 47.33/24.0 h, daemon `DEGRADED` (all 4 services RUNNING), `minifilter_ring_dropped` 5961 > loss budget 0, all other loss/shed counters 0. Added `check-20261219-141902.json` + `guard-20261219-141902.json` to tracked evidence; updated `analysis/current-head/SOAK-FAIL-20261219.md`.
- Release status re-pinned at `73dfa91`: `not_shippable`, board `2/6 PASS, 4/6 OPEN` (`truth_artifacts`, `evidence_debt` PASS; `component_audit`, `release_signature`, `clean_host_e5`, `soak_24h` OPEN). Docs aligned: AGENTS addendum, README status, START-HERE, SCOPE, PHASE-PLAN-STATUS, PRODUCTION_READINESS, TECHNICAL_SPECIFICATION, PROJECT_PLAN, TODO, CHANGELOG.
- Not proven yet: no WDK driver rebuild/test-sign, no driver install/load/unload, no host deploy or clean-host preflight at `73dfa91`, no owner signature over a new bundle, no fresh 24 h soak; F-01 key provisioning and E5-18/19/21 remain NOT_PROVEN. The ring has no suspend/power callback and remains capacity-capped (64 MiB).

## 2026-12-19 — Round 1 remediation, live soak failure, truth reconciliation

**Source commit:** `4bbac96` (`fix(review): W1-01/W3-02..07 + fail-closed soak latch collector`)
**Records commit:** `181732e` (`records: rebaseline truth maps at source 4bbac96 + live soak FAILED latch evidence`)

- Deep all-layer audit findings F-01..F-11 reconciliation was landed earlier at source `de2b47c` (`4ba4f23` truth maps).
- External review W1 (cross-provider ChatGPT) identified W1-01; in-repo verification confirmed it. W3 round (Kimi K3) identified W3-01..W3-07; W3-01 rejected as unreachable on production path (guarded `_query_daemon`, dict-returning `get_health_payload`, `.get()`-only projection), W3-02..W3-07 confirmed and fixed.
- Implemented fixes:
  - `tools/aegisctl/web_dashboard/app.py`: `api_rules_mutate` explicit `ok`/`partial`, HTTP 409 `reload_failed` when write succeeded but reload failed; console partial-success note.
  - `mouth/windows_sec_monitor.rs`: exact 4-hex `\uXXXX`, literal token boundaries + explicit `null`, top-level field precedence over `data.field`; 3 new Rust tests.
  - `tools/aegisctl.py`: `_print_control_query` rc3 refusal vs rc4 JSON `daemon_unreachable`; `cmd_snapshot` `authority.invariant=CHECK_ERROR` fail-closed on verifier exception; components probe exception → `components: null` + `components_error`.
  - `tools/final_audit.py`: soak collector reads `soak-*.json`, `check-*.json`, sticky `failure-latch.json` (unreadable/orphan latch fails closed); subprocess output decoded with UTF-8/errors=replace; `evaluate_soak(artifacts, latches=None)`.
- Tests added/run:
  - `tests/release/test_vr_truth.py`: 2 new soak/latch tests; `test_release_status_separates...` pin updated to `soak_24h == FAILED`.
  - `tests/tools/test_web_dashboard.py`: 2 new W1-01 tests.
  - `tests/tools/test_aegisctl_snapshot_contract.py`: 6 new W3-05/06/07 tests.
  - Targeted tests: 137 passed at final state (earlier 202-test batch passed across CLI/dashboard/release/soak/security/runtime suites). `cargo test --manifest-path mouth/Cargo.toml`: 16 passed. `tools/truth.py verify`: TRUTH_VALID. `scripts/check_summary.py`: SUMMARY_VALID.
- Live soak window `e5-soak-20261217-postboot` (deployed `02f1f19c` bundle from `9c7ff59`):
  - `failure-latch.json`: latched at `2026-12-18T14:59:05+07:00` (`IN_PROGRESS report elapsed_hours reached required_hours`).
  - `check-20261219-135902.json`: FAIL at 47.0/24.0 h; services RUNNING; daemon `DEGRADED`; `minifilter_ring_dropped` 5961 vs baseline 0 (loss budget 0); all other loss/shed counters 0.
  - Timing evidence correlates the drop with host hibernate/low-power resume; 16 MiB minifilter ring overflowed in the resume burst, then stabilized.
  - Recorded in `analysis/current-head/SOAK-FAIL-20261219.md`; live artifacts tracked (`failure-latch.json`, latest check/guard, `monitor.log`).
- Truth reconciliation: `release/release-status.json` status `not_shippable`, board 2/6 PASS / 4/6 OPEN (`truth_artifacts`, `evidence_debt` PASS; `component_audit`, `release_signature`, `clean_host_e5`, `soak_24h` FAILED/open); SCOPE/README/START-HERE/PHASE-PLAN-STATUS/PRODUCTION_READINESS/AGENTS aligned. T20 regenerated at `4bbac96`.
- Added root continuity docs: `PROJECT_PLAN.md`, `TECHNICAL_SPECIFICATION.md`, `DEVELOPMENT_LOG.md`, `TODO.md`, `ARCHITECTURE.md`.

## 2026-12-17..18 — Deep audit + external review rounds (historical summary)

- Deep 8-phase code-level audit of all layers recorded in `analysis/current-head/DEEP-AUDIT-ALL-LAYERS-20261217.md`; detection-only boundary confirmed in code; F-01 (forensic chain HMAC key not provisioned on host) remains open; provisioning script prepared at `scripts/provision-forensic-chain-key.ps1` (NOT executed).
- External review rounds plan/prompt pack and round records in `analysis/current-head/EXTERNAL-REVIEW-CHATGPT-WEB-PLAN-20261218.md` and `EXTERNAL-REVIEW-ROUNDS-20261218.md`.
- Prior soak window `e5-soak-20261215` dispositioned CONTRACT-VOID (monitor-contract closure not achieved); `e5-soak-20261217-postboot` armed for deployed `9c7ff59`/`02f1f19c` bundle.
