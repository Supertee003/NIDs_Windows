# PATCH-RING-HEADROOM-001 — 16 MiB minifilter ring

**FLOW-ID:** FLOW_MAP host-telemetry (minifilter → pipeline ingress)
**TARGET FILES:** `drivers/minifilter/aegis_minifilter.h`, `src/capture/minifilter_reader.zig` (comments only)
**CONTRACT IMPACT:** none. `AEGIS_EVENT_RECORD` (472 B), `READ_EVENTS`, `GET_STATS` and the port name are unchanged.
**ABI / AUTHORITY / STATE IMPACT:** none. Observe-only path; the ring is kernel-side storage.
**EVIDENCE LEVEL:** E2 (compiled, layout tests unchanged) pending a host window.

## Old flow → new flow

Old: the driver refused a record as soon as its 4 MiB ring (8,886 records) was
full, and the reader drains it while pacing itself to its own pipeline share
(up to 5 ms per record). A multi-second storm therefore ended in
`DroppedEvents++`.

New: the same ring, four times larger (16 MiB = 35,544 records). The reader,
the record layout and the loss accounting are unchanged; a burst that the
reader cannot drain instantly is buffered instead of refused.

## Why

The 2026-12-08 window measured exactly this. The host suspended at
`2026-12-09T03:28:49` and resumed at `14:07:26`; the resume storm filled the
ring while the reader paced, and the first check after the resume found
`minifilter_ring_dropped = 4870` with every other counter at 0 and the daemon
DEGRADED. The counter then stayed flat for the rest of the window, so it was
one burst, not a leak. See
[`SOAK-FAIL-20261208-HOST-SLEEP.md`](SOAK-FAIL-20261208-HOST-SLEEP.md).

## Build result

`powershell -File scripts/wdk_build_minifilter.ps1` → BUILD OK,
`build/x64/minifilter/aegis_minifilter.sys`, 10,240 bytes, SHA-256
`910805780967473C0CF69285D68A2914E44387B44F642AAC3EC30E7EFF6996A6`
(previous 4 MiB image `DA36F42C…`).

## Not proven yet

No test-signed load, no installed-bundle run and no soak on this image. The
driver must be replaced on the host before any window can measure it. Until
then this is a compile-level change only.

## Rollback

Revert `AEGIS_RING_SIZE` to `4 * 1024 * 1024`, rebuild, and reinstall the
previous image (`DA36F42C…`).
