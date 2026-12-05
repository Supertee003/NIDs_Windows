# QLOSS-ETW-PACE-001 — the ETW lane now paces itself, and its own loss is published

**Patch:** QLOSS-ETW-PACE-001 · **Flow:** F-HOST-TELEMETRY (ETW → queue admission)
**TARGET HEAD:** `9a3d07d` → **FINAL HEAD:** `1814fa4` (source commit)
**TARGET FILES:** `src/windows/etw_native.c`, `src/windows/etw_realtime.zig`,
`src/pipeline/telemetry_threads.zig`, `src/control/handler_registry.zig`
**TARGET SYMBOLS:** `aegis_etw_query_stats`, `EtwSessionStats`, `querySessionStats`,
`shouldPaceEtw`, `paceEtwShare`, `g_etw_pace_waits`, `etwCallback`, `etwThread`,
`queue.stats.etw`

## The problem this answers

`QLOSS-ETW-CAP-001` measured the shape of the loss in the 2026-12-03/04 window:

* `queue_dropped_total` 3,057 of a 3,500 budget, **all** `source_quota_shed`,
  `shed_overload` 0 — one startup burst spent 87% of the budget;
* the queue peaked at 7,170 of 16,384 (43.8%), so the queue was never the wall: the
  wall was `capture_etw`'s **own fair share** (`SOURCE_OCCUPANCY_CAP` = 7,168);
* the minifilter never shed, because `paceToShare()` sleeps while its share is near
  the cap and lets the kernel ring hold the difference. ETW was the only
  high-volume producer with no such valve.

That record named the fix and its precondition: **option B** (give ETW the same
bounded pacing) is only acceptable if the ETW session's own `EventsLost` is read and
published first, because a paced consumer can move loss *inside* the provider, which
is the silent-loss class this project treats as stop-the-line.

## What changed

**1. The helper reports the session's own accounting** (`src/windows/etw_native.c`):
`aegis_etw_query_stats()` calls `ControlTraceW(..., EVENT_TRACE_CONTROL_QUERY)` into a
**scratch** `EVENT_TRACE_PROPERTIES`, never the stored one that `stop` depends on, and
returns `EventsLost` / `RealTimeBuffersLost` / `LogBuffersLost` / `FreeBuffers`. It
takes the lifecycle lock **shared**, so a query cannot race stop; any non-zero status
is returned to the caller instead of being reported as "zero loss".

**2. The bridge mirrors that struct with a size guard**
(`src/windows/etw_realtime.zig`): `EtwSessionStats` is `extern struct` with
`@compileError` if it is not 16 bytes, so a C-side layout change cannot silently
shift the numbers. `querySessionStats()` returns `null` when no session is active or
the query failed; the caller keeps the last truthful reading rather than publishing a
zero it did not observe.

**3. The consumer paces before it pushes** (`src/pipeline/telemetry_threads.zig`):
`shouldPaceEtw(occupancy, cap, margin)` is a pure gate (saturating add, so a counter
near max cannot wrap into "no pressure"). `etwCallback` calls it after the write/delete
filters and before both the storm-shed policy and `queue.push`, waits at most
`ETW_PACE_MAX_WAITS_MS` = 5 ms in 1 ms steps (the same bound as PACE-MF-001), and
counts every wait in `g_etw_pace_waits`. `ETW_PACE_MARGIN` equals `ETW_SHARE_MARGIN`
(256) by test, so the wait starts at the same line the shed policy uses — a paced row
can never be shed before the pause could help it.

**4. The keeper loop samples the session once a second** (`etwThread`), publishing
`etw.events_lost`, `etw.realtime_buffers_lost`, `etw.free_buffers` and
`etw.pace_waits` in `queue.stats` (`src/control/handler_registry.zig`).

## PATCH RESULT

* **BUILD RESULT:** `cmake --build build --config Release --target aegis_etw_helper`
  clean (MSVC 17.14, no diagnostics); `python tools/stage_helpers.py --stage` staged
  the three helpers; `zig build` exit 0, i.e. the new export resolves against the
  import library (the link is the ABI proof for the added symbol).
* **TEST RESULT:** `zig build test --summary all` → **8/8 steps, 3,346/3,356 passed,
  0 failed, 10 skipped** (the 10 are the pre-existing environment-gated skips, not
  new ones). New tests: `QLOSS-ETW-PACE-001: ETW paces at its own share, and a
  saturated counter cannot wrap out of pressure` (E2) and four `queue.stats.etw`
  presence assertions in `handler_registry.zig` (E2).
* **EVIDENCE LEVEL: E1 (static) + E2 (unit). Not E5.** No host burst and no 24 h
  window has been run on this build source. Nothing here claims that
  `source_quota_shed` stays flat under a real burst — that is the measurement
  `QLOSS-ETW-CAP-001` requires before this change may be called a fix.

## E5 host window (2026-12-06 01:44–01:56 local)

Deployed the build to the installed service and measured it. Operator script and
raw samples live in `admin-evidence/etw-pace-deploy-20261206/` (untracked window
archive; the runs are `burst-20000.json`, `burst-45000.json`, and the cold-start
`burst-60000.json`).

**Deploy (hash-verified, rollback kept).**

| file | installed hash | rollback hash |
|---|---|---|
| `runtime\aegis_nids.exe` | `4B61D55C…9D3CB2` | `09FCCBC4…57E0B94` |
| `runtime\aegis_etw_helper.dll` | `E2403F22…CE5228` | `189E66AC…88B72112` |

Service stopped, files replaced with an asserted hash on both sides, service
started, `AFTER status=Running`. The ABI pair moved together: the executable
imports the new `aegis_etw_query_stats` export.

**Instrumentation is live.** `queue.stats.etw` now reports
`events_lost: 0, realtime_buffers_lost: 0, free_buffers: 16, pace_waits: 0` on a
freshly started daemon — the counter this change was required to publish before
any pacing could be acceptable.

**Burst 1 — 20,000 registry keys (warm pipeline):** 41,091 ETW rows pushed,
`depth_peak` 5,462, `pace_waits` 0, all drop counters 0, `events_lost` 0.
The lane never reached `cap − margin`, so the pause was not needed. Recorded as
**INCONCLUSIVE**, not as a pass: nothing was exercised.

**Burst 2 — 45,000 keys (still warm):** 91,319 rows pushed, `pace_waits` 0,
0 drops, `events_lost` 0, `free_buffers` fell by 4 (session buffers being used).
Also INCONCLUSIVE for the same reason: the warm consumer drained ~24,000 rows/s.

**Burst 3 — 60,000 keys immediately after a service restart** (the shape that
produced the original 3,057-row loss: the window lost its rows while the
consumers were cold):

| quantity | delta |
|---|---|
| `pushed_total` | **+121,271** in 4.88 s |
| `etw.reg_create` / `etw.reg_set` | +61,030 / +60,038 |
| `depth_peak` | **6,914** of a 7,168 share (line 7,168 − 256 = 6,912) |
| `etw.pace_waits` | **+11** — the pause engaged |
| `dropped_total` / `source_quota_shed` / `shed_overload` | **0 / 0 / 0** |
| `etw.events_lost` / `realtime_buffers_lost` | **0 / 0** |
| `etw.free_buffers` | 30 → 23 (session buffers carried the pause) |

**Verdict: PASS** against the acceptance criterion written in
`QLOSS-ETW-CAP-001` (pace engaged, `source_quota_shed` flat, `events_lost == 0`).
121,271 rows crossed the lane in under five seconds with zero pipeline loss and
zero provider loss, and the row count is 39× the 3,057 that the same shape used
to lose. The pause is what absorbed it: `depth` peaked 2 slots under the margin
line and then drained to 0.

What this does **not** prove: that a burst longer than the session's buffer depth
(32 × 256 KB) is also free — the bound is 5 ms per record, so a sustained burst
beyond that moves loss into `events_lost`, where it is counted rather than
silent. This window's burst was ~5 s; a sustained storm is a different shape.

## What is still open (stated, not implied)

1. ~~**E5 burst acceptance.**~~ **Closed above** on build `4B61D55C` at 2026-12-06
   01:56 local: `pace_waits +11`, `source_quota_shed 0`, `events_lost 0` at a
   `depth_peak` of 6,914. The open part is the sustained-storm bound, not the
   short burst.
2. **Wave 24 h window.** A re-scored window needs a fresh install and a full 24 h on
   this build source (`1814fa4`); the closed window (build source `a3acb97`, PASS at
   3,057/3,500) does not carry over.
3. **The trade still exists.** Pacing does not create capacity. A burst longer than
   5 ms/record × the session's buffer depth will surface as `events_lost` — now
   counted, which is the point, but it is a loss either way.

## Rollback

Revert `1814fa4`. The helper DLL, import library and staged copy must be rebuilt and
re-staged in the same step (`cmake --build build --config Release --target
aegis_etw_helper && python tools/stage_helpers.py --stage`), because the Zig
executable imports the new symbol and an older DLL would fail at load with
`STATUS_ENTRYPOINT_NOT_FOUND`. That pairing is why the export, the extern, and the
staging step are one patch, not three.
