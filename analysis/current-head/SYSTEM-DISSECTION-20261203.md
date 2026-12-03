# AEGIS NIDS Windows — full dissection, 2026-12-03

Build source: `a3acb97` · worktree clean at write time · records-only commits follow.

This note answers one question: **what is still wrong, after every mechanism was
exercised on this host?** It lists what was measured, not what was hoped.

---

## 1. Measured state

| Surface | Command | Result |
|---|---|---|
| Gates | `python tools/final_audit.py` | **4/6 PASS** — `release_signature` and `soak_24h` OPEN |
| Truth | `python tools/truth.py verify` | TRUTH_VALID, source `a3acb97`, source paths clean |
| Digests | `release_engineering.py --refresh-digests` | 674/674 artifacts match |
| Evidence debt | `python tools/evidence_debt.py` | 722 product files, **0** unnamed (baseline 0) |
| Python suite | `python -m pytest -q` | **1459 passed, 4 skipped, 1 xfailed, 1 xpassed**, 27 subtests |
| Zig | `zig build` · `zig build test` | 0 · 0 |
| Rust PEP | `cargo build --release` | 0 |
| Go nose | `go build` in `nose/` | 0 |
| TypeScript | `npm run typecheck` in `ts_policy/` | 0 |
| Native helpers | `cmake --build build --config Release` + `stage_helpers.py --stage` | 3 helpers staged, hashes match `zig-out/bin` |
| Live health | `aegisctl health` | `state RUNNING`, `degraded False`, `queue_dropped_total 0`, `loss_budget 0`, `exactly_once.duplicate_event_ids 0`, `endpoint_ownership CLEAR` |
| Live workers | `aegisctl diagnose` | pipeline/sensor/nose/etw/fim/registry READY, aggregate `failed: no`, mask 0 |
| Deployed vs built | sha256 of runtime dir vs `zig-out/bin` | identical (`583D9EDD…`, helper `6A17BE7B…`) |

## 2. Mechanisms, one by one

| Mechanism | How it was proven | Verdict |
|---|---|---|
| Packet acquisition (Nose) | `data_plane.nose_frames_read 51147`, rejected 0, dropped 0, duplicate ids 0 | live, no loss |
| ETW process lane | `etw process_start` climbing (2,180 → 2,234 across probes), pre-decode gate bounded (4.2 M dropped by design, `dropped_unmapped 0`) | live |
| ETW file lane + QLOSS A | `name_delete_filtered 540`, `delete_aggregate_events 10` | live |
| Minifilter FIM | `minifilter.pipeline_dropped 0`, worker `fim_ready` | live |
| WFP kernel telemetry | worker `sensor_ready`, `capabilities.wfp true` | live |
| Detection (AC + layered rules) | `rules_loaded 23`, R1001/R1002 fire on canary paths, R9059/R0088 on wire only | live, layer-scoped |
| Forensic ring + search | `payload_contains` matched real rows; rule/prefix/source fields all answer | live |
| Chain integrity | `forensic verify` TRUTH_VALID, digests 674 | verified |
| Control plane | `diagnose` answers, `endpoint_ownership control pipe REACHABLE` | live |
| Rust PEP (detection-only authority) | `rust_pep.state READY`, `host_effect_capable False`, `canonical True` | correct posture |
| Brain (Tier-2) | `[OWNED] brain channel: pythonw.exe` (schema-correct reply, pid 18148) | live |
| Version truth | `5.0.0` product/runtime, installer/bundle `6.0.0` | two axes, documented |

## 3. Defects found and fixed on 2026-12-03

1. **Installer label drifted from the documented bundle line** — `installer/aegis.nsi`
   and `tools/installer.py` said 5.0.0 while the manual's bundle line is 6.0.0.
   Product/runtime kept at 5.0.0 by design. (E2)
2. **`build-helper/` was committed** — a local CMake tree entered the manifest and
   turned `evidence_debt` red (0 → 2 unnamed). Removed from the index, ignored.
3. **Two E5 window scripts had no evidence entry** — named instead of trimming the
   baseline, so the ratchet stays at 0 the honest way.
4. **CI drivers job lost its manual-only guard** and had become a run dependency of
   `package-release`, which the recorded design forbids (no hosted WDK run has ever
   been green). Guard restored, dependency removed; the pin now asserts the canonical
   WDK scripts instead of the retired `build_drivers.bat`.
5. **The bridge-authority pin was import-based** — `src/capture/wfp_telemetry.zig`
   legitimately imports `wfp_ioctl` for wire constants. The pin now accepts a
   constants-only importer and forbids any device open / IOCTL / `GENERIC_WRITE` in it.
6. **Helper built in the wrong directory** left `build/Release` and `zig-out/bin`
   stale, which failed the installer freshness gate; rebuilt canonically, staged, and
   the runtime redeployed so installed == built.
7. **A stray elevated `pythonw` still mapped `dist\aegis_ipc.dll`** — stopped (PID
   5380); the file is writable again.
8. **`AGENTS.md` carried a stale build-source head** (`0ec64c6`); it now reads
   `a3acb97` per ADR-0008.

## 4. What remains — 3 items, and why each one is not a code fix

| # | Item | Why it cannot be closed by an agent here |
|---|---|---|
| 1 | `GAP-QLOSS-ISOLATION-002` (OPEN) | Its acceptance criteria are (a) a storm comparison against the QLOSS baseline and (b) a passing 24 h soak. Both consume the host for a full day; the code side (A: delete filter + aggregate, counters, ADR-0014 record) is done and live. |
| 2 | `release_signature` gate | The ed25519 release key is custody-owned by the operator and by ADR-0005 never lives on this host. A new RC from `a3acb97` can be built here, but signing needs `sign_release.py --sign --key-file <offline key>`. |
| 3 | `soak_24h` gate | Requires 24 h with the host untouched. The 2026-11-19 window failed at 18.03 h (DEGRADED + `queue_dropped 5177` > 3500) on the pre-QLOSS build; the current build measures `dropped 0` and `degraded False`, but only a full window can prove it. |

Two further items are permanent limitations of this machine and are recorded as
limitations, never as passes: **D1** driver signing (EV certificate, Partner Center,
HLK) and a **true clean-machine boot model** (this host has the toolchain, Npcap and a
test certificate installed).

## 5. Order of the last three steps

1. Build the RC bundle from `a3acb97` and sign it offline (operator key).
2. Install on this host and run the upgrade/rollback drill (`upgrade_rollback.py`).
3. Start `host_soak_check.py --hours 24 --loss-budget 3500 --shed-budget 20000` and
   touch nothing for 24 h. Then the board is 6/6 and the release is SHIPPABLE.
