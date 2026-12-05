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

## What is still open (stated, not implied)

1. **E5 burst acceptance.** The record's own acceptance was: a burst that fills the
   ETW share must show `events_lost == 0` **and** `source_quota_shed` flat, with
   `etw.pace_waits > 0` proving the pause was the thing that absorbed it. Until that
   runs on the installed daemon, the pacing is a design plus unit evidence.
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
