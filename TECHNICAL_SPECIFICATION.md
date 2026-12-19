# TECHNICAL_SPECIFICATION — AEGIS NIDS Windows

**As of:** 2026-12-19 · **Build source:** `73dfa9104204a0ddcdb744f5ef8feb1473eb1148`
**Scope authority:** [`docs/SCOPE.md`](docs/SCOPE.md) · **Status authority:** [`release/release-status.json`](release/release-status.json)

This document is the working technical specification index. Detailed canonical contracts live in the linked repository documents; where they disagree with current source at HEAD or live runtime behavior, source/runtime wins and the discrepancy is a defect.

## 1. System identity and boundary

- **Product:** AEGIS Kernel NIDS for Windows — detection-only / observe-only.
- **No host effect:** production runtime never blocks, terminates, quarantines or isolates. `prevention_gate=closed`, `host_effect_capable=false`.
- **Authority model:** Zig runtime spine owns orchestration/detection/correlation/forensics; Go Nose owns packet acquisition/I/O; C/C++ Windows adapters own ETW/FIM/Registry/WFP telemetry; Python Brain is analytics/advisory; Rust owns crypto/trust and detection-only PEP evaluation/authorization evidence (no host effect); TypeScript owns offline policy authoring/simulation; Cython only for measured Python hot loops.
- **Canonical machine truth:** `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`, `build_truth.json`, `runtime_manifest.json`, `inventory.json`, `reference_map.json`, `AI_CONTEXT.md`.
- **Source boundary (ADR-0008):** build source commit = last commit touching source/build paths (`tools/truth.py` `SOURCE_PATHS`). Records-only commits do not move it. After a source change run `python tools/rebuild_truth.py`; verify with `python tools/truth.py verify` → `TRUTH_VALID`.

## 2. Runtime architecture and flows

- **Canonical event schema:** shared across Zig/Go/C++/Python/brain; wire changes require all schema codecs + shared `event_v*` vector in the same patch (see `shared/protocol/wire_v2.md`, `docs/contracts/`).
- **Main pipeline (see `FLOW_MAP.json`):** Windows/Npcap + host telemetry → Nose/adapters → named pipe/C ABI → Zig core validation/event queue → flow/reassembly → detection (30 rules) → correlation → incident → observe-only policy/Rust PEP evidence → hash/CRC/HMAC forensic chain → durability → verify/search/replay/export → CLI/dashboard/Mouth/Brain.
- **Forensics:** append-only hash-chained records with CRC; optional HMAC-keyed mode (`configs/forensic_chain.key`, locked after first append; zero-key legacy mode exists but is a known F-01 host provisioning gap).
- **Control plane:** `tools/aegisctl/api/control_api.py` talks to daemon named pipe/control API. Envelope responses can be refusal or data; `tools/aegisctl/contracts.py` projects operator labels (`OBSERVE_ONLY`, `CONTRACT_VIOLATION`) fail-closed.
- **CLI snapshot contract (`aegisctl snapshot`, W3-05/06/07):**
  - `_print_control_query`: rc `3` = daemon answered with a refusal envelope (JSON retains refusal code/state/reason/audit_id); rc `4` = daemon unreachable/pipe contention (JSON `reason: daemon_unreachable`).
  - `cmd_snapshot`: `authority.invariant` is `HELD`, `VIOLATED`, or `CHECK_ERROR` on verifier exception (with `authority.error`); `CHECK_ERROR`/`VIOLATED` never present as controlled enforcement or confirmed host effect.
  - component probe exception emits `components: null` + `components_error` (never an empty list with `available: true`).
  - control query missing/null responses emit `available: false`, `reason: control_query_failed`, rc 3; unexpected envelope shapes emit `control_query_shape`, rc 3.
- **Web dashboard (`tools/aegisctl/web_dashboard/app.py`):** read-only operator projection plus controlled rule mutation endpoints. `POST /api/rules/mutate` returns HTTP 200 only when the write and following `rules reload` both succeed (`ok: true, partial: false`); a successful write with failed reload returns HTTP 409 with `ok: false, partial: true, error: reload_failed` and the console shows partial success; failed write returns 409 `ok: false, partial: false, reload: null`.
- **Mouth Rust presenter (`mouth/windows_sec_monitor.rs`):** parses status/health JSON lines strictly: `\uXXXX` requires exactly 4 ASCII hex digits; `true`/`false`/`null` literals require token boundaries; `null` parses as `"null"`; top-level field takes precedence over `data.field` regardless of document order.

## 3. Canonical build and test commands

```powershell
zig build                                            # runtime spine aegis_nids.exe
cargo build --release                                # Rust PEP aegis_pep.dll
cmake -B build && cmake --build build                # native C/C++ adapters (3 DLLs)
cd nose && go build -o aegis-nose.exe .              # Go packet acquisition
python brain/windows_brain.py                        # interpreted Tier-2 analytics
cd ts_policy && npm run typecheck && npm run test:all # advisory policy authoring only
```

Additional verification:

```powershell
python tools/truth.py verify
python tools/rebuild_truth.py
python scripts/check_summary.py
python tools/final_audit.py --release-check
python -m pytest tests/release/test_vr_truth.py tests/release/test_release_board.py -q
cargo test --manifest-path mouth/Cargo.toml
```

## 4. Release gates (fail-closed)

`tools/final_audit.py` evaluates six gates from recorded artifacts at the current build source:

| Gate | Meaning |
|---|---|
| `truth_artifacts` | `truth.py verify` TRUTH_VALID + `check_summary.py` SUMMARY_VALID |
| `component_audit` | Component audit complete, Part I modules/prod failures, Part II holds (Windows-Verified requires a recorded current-source clean-host preflight bound to a deploy artifact; ignored `build/x64/*.sys` files are not evidence), golden path declared |
| `release_signature` | Owner Ed25519 signature over release bundle SHA256SUMS; signed tree must contain the current runtime commit |
| `clean_host_e5` | Clean-host preflight PASS bound to deployed bundle + deploy artifact from current source |
| `soak_24h` | Newest soak `check-*.json`/`soak-*.json` PASS ≥24 h with no problems AND no sticky `failure-latch.json` for that window; unreadable/orphan latch fails closed |
| `evidence_debt` | Unnamed product files ≤ baseline |

**Soak monitor semantics:** a failed window writes `failure-latch.json`; all later guard/check runs stay latched FAIL. The gate collector reads `**/soak-*.json`, `**/check-*.json`, and `**/failure-latch.json`; a latch for the window start outranks later samples (sticky), unreadable/orphan latches fail closed. Thresholds, loss budget, verdicts and latch rules are never relaxed to obtain PASS.

## 5. Current source/release state (snapshot)

- Board at `73dfa91`: **2/6 PASS, 4/6 OPEN — NOT SHIPPABLE**.
- `component_audit` OPEN (Part II Windows-Verified 4/5: requires recorded current-source host preflight/deploy; ignored `build/x64/*.sys` files are not evidence).
- `release_signature` OPEN (signed `02f1f19c` tree from `9c7ff59` predates current source).
- `clean_host_e5` OPEN (no deploy/preflight from current source).
- `soak_24h` **FAILED** — window `e5-soak-20261217-postboot` latched `2026-12-18T14:59:05+07:00`; latest recorded `check-20261219-143902.json` FAIL at 47.66/24.0 h: daemon `DEGRADED`, services RUNNING, `minifilter_ring_dropped` 5961 > loss budget 0. See `analysis/current-head/SOAK-FAIL-20261219.md`.
- `evidence_debt` PASS.

## 6. Known limitations / open technical items

- Minifilter ring overflow on host suspend/hibernate resume storm (leading cause of current soak failure). `RING-DYNAMIC-001` (build source `73dfa91`) replaces the fixed 16 MiB ring with a lock-protected chain of 1024-record chunks: 16 MiB retained steady-state budget, 64 MiB hard ceiling (139 chunks / 142,336 records), spare chunks trimmed as backlog drains, cap or pool exhaustion still counted in `DroppedEvents`; record layout and `READ_EVENTS`/`GET_STATS` unchanged. Evidence is an E2 host harness compiling the real storage functions (5 cases including a 45,000-record storm and hard-cap counted drops) plus WDK syntax parse; no WDK rebuild, driver load, host E5 or fresh soak PASS is claimed yet. The design has no suspend/power callback and remains capacity-capped.
- F-01: forensic chain HMAC key not provisioned on installed host; provisioning script prepared but not executed.
- E5 residuals: E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof NOT_PROVEN.
- Additional curriculum/architecture gaps tracked in `TODO.md` and deep audit records under `analysis/current-head/`.

## 7. Related canonical documents

- [`AGENTS.md`](AGENTS.md) — engineering rules, patch transaction, stop-line triggers.
- [`docs/PROJECT-COMPLETION-PLAN.md`](docs/PROJECT-COMPLETION-PLAN.md) — phase numbering.
- [`docs/AEGIS_Command_Center_Pro_Reference.md`](docs/AEGIS_Command_Center_Pro_Reference.md), [`docs/runtime/DASHBOARD_HTTP_CONTRACT.md`](docs/runtime/DASHBOARD_HTTP_CONTRACT.md) — CLI/dashboard contracts.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (historical/superseded pointer) and [`docs/architecture/ARCHITECTURE_CANONICAL.md`](docs/architecture/ARCHITECTURE_CANONICAL.md), [`docs/architecture/ARCHITECTURE-TRUTH.md`](docs/architecture/ARCHITECTURE-TRUTH.md) — architecture context.
- [`docs/OPERATOR-SURFACE-MATRIX.md`](docs/OPERATOR-SURFACE-MATRIX.md), [`docs/runtime/COMPONENT_MATRIX.md`](docs/runtime/COMPONENT_MATRIX.md) — component/operator surface maps.
- [`analysis/current-head/DEEP-AUDIT-ALL-LAYERS-20261217.md`](analysis/current-head/DEEP-AUDIT-ALL-LAYERS-20261217.md), [`analysis/current-head/EXTERNAL-REVIEW-ROUNDS-20261218.md`](analysis/current-head/EXTERNAL-REVIEW-ROUNDS-20261218.md), [`analysis/current-head/SOAK-FAIL-20261219.md`](analysis/current-head/SOAK-FAIL-20261219.md).
