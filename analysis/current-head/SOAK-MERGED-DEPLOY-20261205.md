# SOAK-MERGED-DEPLOY-20261205 — merged main build installed, new 24 h window open

**Build source:** `b59d31c628839da81e83cc82554e70c0556ac9ec` (main tree after the
consolidation merge; records commits `3fbb302`, `cea7a6f` follow it and do not
change source)
**Evidence level:** E5 (host deploy + live zero-loss window **open**, no verdict)
**Window start:** `2026-12-05T22:05:54+07:00`
**Verdict:** none yet — `soak_24h` stays OPEN until the 24 h check says PASS

---

## 1. The previous window was closed as a 1.67 h diagnostic

The window opened at `2026-12-05T20:07:51` ran on the integration build
(source `c6a8415`, exe `9F7D2351…`). It was frozen at `2026-12-05T21:47:52`
because that build is ~3.7 k source lines behind the merged tree and can never
close `soak_24h` for it.

| Check | Result |
|---|---|
| elapsed | 1.67 h |
| services | AegisNids / AegisAggregator / AegisWfp / AegisMinifilter all RUNNING |
| counters_delta (zero-loss gate) | all 0: queue_dropped_total, nose_frames_rejected, nose_frames_dropped, nose_pipe_errors, minifilter_ring_dropped, minifilter_pipeline_dropped, shed_overload |
| verdict (tool at `c6a8415`) | PASS |
| verdict (tool at `b59d31c`, adds restart-generation check) | PASS |

Evidence: `D:\aegis-tmp\soak-evidence\soak1h-logfix-c6a8415-20261205-2007\`
(`baseline.json`, `start.txt`, 20 samples, `check-1h-diagnostic.json`,
`check-1h-diagnostic-current-tool.json`).

The pinned `c6a8415` tool first returned FAIL with
`ModuleNotFoundError: No module named 'aegisctl'` because it was executed from
outside `tools/`; re-running with `PYTHONPATH=D:\aegis-tmp\wt-logfix\tools`
returned PASS with all-zero deltas. The failure was a harness path problem, not
a counter movement, and both results are kept.

## 2. Merged build matrix (all exit 0)

| Artifact | SHA-256 | Bytes |
|---|---|---|
| `zig-out/bin/aegis_nids.exe` | `6FED3D6FAD5966DF47C04AB4D59C354395E5468FC87D1515E9DBECCD9566A7A0` | 5,313,024 |
| `target/release/aegis_pep.dll` | `416360DEACE626E9651859EEC2CA2158F7FC0E4E96DD64F66960A5D6A2CEFC68` | 2,702,336 |
| `build/Release/aegis_etw_helper.dll` | `189E66AC5CD6E3AB7BA778E357DD72458CBD5BF68FB249B0D37716E388B72112` | 19,456 |
| `build/Release/aegis_fim_helper.dll` | `9C7A11872083E5DA3BCC9ECEF0619356324FB26C3B6CC0E51468B5FC9019FD99` | 14,848 |
| `build/Release/aegis_wfp_user.dll` | `FE813216EFDD1E9205DDBD8D23C0D37B08CF6A299E50516FE37E3A59D26FA036` | 14,336 |
| `nose/aegis-nose.exe` | `1C749F04314C0B30B41A092F71722E076EB5E9FFD316E1F57021144B68B89239` | 6,989,312 |

Commands: `zig build -Doptimize=ReleaseSafe`, `cargo build --release`,
`cmake -B build -A x64 && cmake --build build --config Release`,
`cd nose && go build -o aegis-nose.exe .`, `zig build test --summary all`
(3,399 / 3,410 passed, 11 skipped, 0 failed).

`zig-out/bin/aegis_pep.dll` is stale (7:28 PM); the deploy staged the fresh
`target/release` copy. Running the exe without its sibling DLLs fails with
`0xC0000135` (STATUS_DLL_NOT_FOUND), so `--version` was verified from a staging
directory containing all runtime DLLs: `AEGIS NIDS v5.0.0`.

## 3. Deploy

Script: `D:\aegis-tmp\deploy-merged-20261205.ps1` (elevated).
Backup: `D:\aegis-tmp\deploy-backup-merged-20261205-215341\` (previous runtime
DLLs/exe, previous `manifest.json`, previous `aegis-nose.exe`, `pre-deploy.json`).
Report: `D:\aegis-tmp\deploy-merged-20261205-215341.json`.

Replaced: `aegis_nids.exe`, `aegis_pep.dll`, `aegis_etw_helper.dll`,
`aegis_fim_helper.dll`, `aegis_wfp_user.dll`, and the Go nose at
`D:\NIDs_Windows\nose\aegis-nose.exe`. The manifest digests for the five runtime
artifacts were refreshed.

The old nose (`D:\NIDs_Windows\nose\aegis-nose.exe`, started 2026-12-02, codex
line) was stopped and replaced because `git diff --stat 0a3a174 HEAD -- nose/`
is 1,198 insertions across 15 files: a soak on the old nose would not cover the
shipping source. The new nose was started with the same arguments
(`-capture -iface \Device\NPF_Loopback`).

Post-deploy (21:54:15): service Running, runtime RUNNING, `degraded=false`,
`nose_connected=true`, `nose_frames_rejected=0`, `nose_pipe_errors=0`,
`pushed_total=4168`, `dropped_total=0`, `fim_self_filtered=13`,
`D:\AEGIS\logs\aegis_core.ndjson` 4,508,363 B growing,
`C:\Windows\System32\logs\aegis_core.ndjson` frozen at 48,508,997 B.

The merged nose and daemon agree on the V3 producer identity
(`nose_last_producer_epoch`, `nose_last_producer_generation`,
`nose_producer_duplicate/gap/invalid/regression` all 0).

## 4. New window

`D:\aegis-tmp\soak-merged\active\` — `start.txt`:
`start=2026-12-05T22:05:54`, `exe_sha256=6FED3D6F…`, `dropped_at_start=0`.
Baseline `check-0000.json` verdict PASS (window still open, exit 2 expected).
Sampler: 5-minute cadence to `samples.ndjson`; latches `failure.json` on the
first observed loss or degraded state.

Live snapshot at 13.3 min: pushed 117,451, dropped 0, depth 0, peak 1,918,
source_quota_shed 0, reserved_tail_shed 0, shed_overload 0,
`fim_self_filtered=300`, degraded false, nose connected, rejected 0,
pipe errors 0, WFP `npcap_primary` / `kernel_owned=false` / state ok.
Per source: npcap 2,113 / etw 91,353 / fim 10,745 / registry 137 /
pipe_monitor 80 / host_net 96 / wfp 12,927 — all dropped 0.

## 5. Coverage and gaps (must be read with the verdict)

Installed from the merged tree: daemon, Rust PEP, three C helpers, Go nose.

**Not rebuilt / not replaced:**

| Component | Installed binary | Source vs merged tree |
|---|---|---|
| `drivers/aegis_wfp.sys` | 2026-12-03 build | **differs**: `drivers/wfp_callout` has +51 lines (payload header, callout, header) |
| `drivers/aegis_minifilter.sys` | 2026-12-03 build | no source diff in `drivers/minifilter` (unchanged) |
| `runtime/aegis_ipc.dll` | 2026-09-24 build | `bridge/` source identical to merged tree |
| `go/aggregator` service | `D:\NIDs_Windows\go\aggregator\aegis-aggregator-service.exe`, 2026-12-02 | `go/aggregator` source identical to merged tree |
| `configs/*.json` | unchanged | identical |

Consequences: the window proves the user-mode runtime + nose from `b59d31c`, not
the WFP driver, which is still the 2026-12-03 signed binary. WFP is in
`npcap_primary` mode (`kernel_owned=false`), so the driver is not on this
window's enforcement path, but **a release built from `b59d31c` must rebuild and
sign the driver** (owner key is external).

The installed runtime is **unsigned**. No signature, driver, HLK or kernel-IDS
claim is made here.

## 6. Rollback

```
Stop-Service AegisNids
Stop-Process -Name aegis-nose -Force
$b = 'D:\aegis-tmp\deploy-backup-merged-20261205-215341'
$r = 'C:\Program Files\AEGIS NIDS\runtime'
foreach ($f in 'aegis_nids.exe','aegis_pep.dll','aegis_etw_helper.dll','aegis_fim_helper.dll','aegis_wfp_user.dll') {
    Copy-Item (Join-Path $b $f) $r -Force
}
Copy-Item (Join-Path $b 'manifest.json') 'C:\Program Files\AEGIS NIDS\manifest.json' -Force
Copy-Item (Join-Path $b 'aegis-nose.exe') 'D:\NIDs_Windows\nose\aegis-nose.exe' -Force
Start-Service AegisNids
Start-Process -Verb RunAs -FilePath 'D:\NIDs_Windows\nose\aegis-nose.exe' -WorkingDirectory 'D:\NIDs_Windows\nose' -ArgumentList '-capture','-iface','\Device\NPF_Loopback'
```

A rollback voids the window (the daemon restarts), which is the same rule that
applies to any restart.
