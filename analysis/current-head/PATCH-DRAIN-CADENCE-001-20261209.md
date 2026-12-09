# PATCH-DRAIN-CADENCE-001 — remove the idle-wake ceiling on the minifilter reader

**FLOW-ID:** FLOW_MAP host telemetry (minifilter ring → pipeline ingress)
**TARGET FILES:** `src/capture/minifilter_reader.zig`
**CONTRACT IMPACT:** none. Pull size, record layout, `READ_EVENTS`/`GET_STATS`
and the port name are unchanged.
**ABI / AUTHORITY / STATE IMPACT:** none. Observe-only path.
**EVIDENCE LEVEL:** E2 (unit + build) pending a host window.

## Why

Two windows failed the same way. `SOAK-FAIL-20261209-DRAIN-DEFICIT.md` records
the measurement: 226 rows/s drained while the ring still filled, with
`pipeline_dropped: 0` and `dropped_total: 0`. The loss was entirely kernel-side.

Root cause is the idle cadence, not the ring size:

- The reader drains the ring, finds it empty, and sleeps 50 ms.
- Under steady trickle a pull returns ~10 records, so the ceiling is
  20 pulls/s × 10 rows ≈ 200 rows/s. The host produced a few rows per second
  more than that, so the 16 MiB ring filled in about 14 minutes and then
  dropped steadily.
- A second defect hid this: `interruptibleSleep()` advanced in 50 ms steps, so
  any request to sleep 5 ms actually slept 50 ms. The cadence could not be
  lowered without fixing that first.

## Old flow → new flow

Old: fixed 50 ms sleep after every empty pull; `interruptibleSleep(ms)` rounds up
to a multiple of 50 ms.

New: 5 ms after an empty pull (10× the pull rate) and 50 ms only after 20 empty
pulls in a row; `interruptibleSleep` advances in 5 ms steps, so a short sleep is
really short.

## Invariant

`idleSleepMs(streak) < 50` for `streak < 20`, and `== 50` at or above it. The
pure function is tested; `IDLE_SLEEP_MS < IDLE_SLEEP_LONG_MS` is asserted.

## Build and test result

- `zig build` exit 0, `zig build test` exit 0 on this host.
- The per-record pacing (`PACE-MF-001`) is deliberately unchanged: it is what
  keeps `pipeline_dropped` at 0 while the queue share is full.

## Rollback

Restore `IDLE_SLEEP_MS = 50`, the `slept += 50` step, and the fixed sleep call.
