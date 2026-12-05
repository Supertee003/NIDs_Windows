## Log-loop fix + shed attribution on the codex line, deployed 2026-12-05

**Date:** 2026-12-05
**Branch:** `integration/logpath-on-codex` (based on `codex/o2-etw-context` @ `0a3a174`)
**Source commits:** `8092685` (absolute producer-owned log paths + FIM self-write filter), `c6a8415` (`DIAG-SHED-ATTR-001` port)
**Evidence level:** E2 for the code (`zig build test`, unit-pinned predicates); E5-partial for the
deploy observation below (installed binary verified by hash + live counters). No 24 h soak has
completed; nothing here is a release qualification.

### Why

The installed binary `583D9EDD…` (release `T20-final/b64a8de`, source `a3acb97`) still resolved its
forensic log path relatively, so the Windows service (`cwd = C:\Windows\System32`) appended every
evidence row to `C:\Windows\System32\logs\aegis_core.ndjson` (48,400,570 B and growing at
2026-12-05 19:45). That is the ROOT-CAUSE-SOAK-FAIL-C01E809-20261130 loop surface: a write under
System32 matched rule R1001 and produced more evidence. The branch carried the 100 MB × 7 rotation
but never moved the path.

### Patch (carried onto the codex line, not replacing it)

| File | Change |
|---|---|
| `src/core/log_paths.zig` (new) | absolute `D:\AEGIS\logs` literals, `ensureDir()`, `isOwnLogPath()` (drive and `\Device\HarddiskVolumeN` forms, case-insensitive; legacy System32 deliberately NOT matched) |
| `src/forensic/forensic_log.zig` | writer uses `log_paths.EVIDENCE_PATH` and rotates under `log_paths.LOG_DIR`; 100 MB × 7 kept |
| `src/capture/minifilter_reader.zig` | FIM payload naming our own log directory is consumed before queueing and counted in `fim_self_filtered` (not a pipeline drop) |
| `src/pipeline/runtime_state.zig` | `g_fim_self_filtered`, `g_quota_shed_first_ms/last_ms/peak_depth` |
| `src/pipeline/event_queue.zig` | quota-refusal site stamps first/last time and peak depth |
| `src/control/handler_registry.zig` | `queue.stats` adds `fim_self_filtered` and `shed_attribution {first_ms,last_ms,peak_depth}` (keeps the codex `boot_id`/`boot_started_ms`/`uptime_ms` fields) |
| `src/all_tests.zig` | imports `core/log_paths.zig` so its E2 tests run |

### Build and tests

```
cargo build --release                       -> exit 0
cmake -B build -A x64 && cmake --build build --config Release -> exit 0
zig build -Doptimize=ReleaseSafe            -> exit 0
zig build test --summary all (fresh cache)  -> 3,347 passed, 11 skipped, 0 failed
```

Body: `aegis_nids.exe` 5,270,016 B, SHA256
`9F7D23511C2E8153043C3ADEAF28B3EDECCEBC6F40596CDBCAA069F8ED9747C2`.

### Deploy (2026-12-05 20:07, elevated, host LAPTOP-PPN)

Replaced `aegis_nids.exe`, `aegis_pep.dll`, `aegis_etw_helper.dll`, `aegis_fim_helper.dll`,
`aegis_wfp_user.dll` under `C:\Program Files\AEGIS NIDS\runtime`; manifest digests refreshed;
service `AegisNids` restarted. Backup: `D:\aegis-tmp\deploy-backup-20261205-200702`.

| Observation | Before | After |
|---|---|---|
| installed exe | `583D9EDD…` (signed release tree `b64a8de`, source `a3acb97`) | `9F7D2351…` (this branch, unsigned) |
| `D:\AEGIS\logs\aegis_core.ndjson` | 3,003,992 B (pre-existing from earlier work) | exists, 3,007,779 B and growing |
| `C:\Windows\System32\logs\aegis_core.ndjson` | 48,507,488 B at stop | 48,508,997 B, mtime 2026-12-05 20:07:03 — frozen |
| `queue.stats` | no attribution fields | `shed_attribution` present, `fim_self_filtered` present |
| queue at +2.1 min | — | pushed 38,642, dropped 0, depth_peak 1,769 / cap 7,168, quota shed 0 |

A zero-loss window (`--loss-budget 0 --shed-budget 0`, baseline at 20:07:51) is open; its verdict
is owned by `tools/host_soak_check.py` at 24 h, not by this note.

### Open issues this note does NOT close

1. **Provenance mismatch.** The T20 board's `release_signature` gate signs release tree
   `T20-final/b64a8de` containing runtime `a3acb97`. The installed binary is now an unsigned
   integration build. The signed artifact is unchanged and still lacks this fix; a new signed
   release tree is required before any SHIPPABLE claim can describe what the host runs.
2. **Soak criterion conflict.** The codex board's `soak_24h` PASS (`admin-evidence/e5-soak-20261204/soak-24h-final.json`,
   24.17 h) was evaluated with a 3,500-row loss budget; the `main` board's `soak_24h` criterion is
   zero loss/shed. Both records exist; the zero-loss window above is the attempt to satisfy the
   stricter one without changing either.
3. **Registry lane.** `DIAG-SHED-ATTR-001` is now live so a future refusal can be attributed to a
   burst or to sustained pressure; ADR-0015 remains PROPOSED and unimplemented.
