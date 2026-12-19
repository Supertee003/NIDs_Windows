# PATCH-RING-DYNAMIC-001 - dynamic chunked minifilter ring

**FLOW-ID:** FLOW_MAP host-telemetry (minifilter -> pipeline ingress)
**TARGET HEAD:** build source `4bbac968290790b723f19e6a51a4b1960476ea3f` (prior)
**TARGET FILES:** `drivers/minifilter/aegis_minifilter.h`,
`drivers/minifilter/aegis_minifilter_comm.c`,
`drivers/minifilter/aegis_minifilter.c` (log line),
`src/capture/minifilter_reader.zig` (doc comments only),
`tests/release/minifilter_ring_host_test.c`,
`tests/release/minifilter_ring_stub/fltKernel.h`,
`tests/release/test_minifilter_ring.py`
**CONTRACT IMPACT:** none. `AEGIS_EVENT_RECORD` (472 B), `READ_EVENTS`, the
4-ULONG `GET_STATS` response and the port name are unchanged.
**ABI / AUTHORITY / STATE IMPACT:** none on host effects. Observe-only kernel
path; the file-scope `g_RingLock` teardown contract (#50) is preserved.
**IN-SCOPE:** ring storage growth/trim, counted-drop semantics, host E2 test.
**OUT-OF-SCOPE:** power/suspend callbacks, loss budget, verdict rules,
production EV signing, host deploy/soak.
**EVIDENCE LEVEL:** E2 host harness (real production C storage functions
compiled with MSVC/WDK syntax parse of the driver sources); no driver load,
no host qualification yet.

## Old flow -> new flow

Old: a single fixed byte ring of 16 MiB (`AEGIS_RING_SIZE`) held 35,544
records. Once full, `AegisRingWriteEvent` incremented `DroppedEvents` and
returned `STATUS_INSUFFICIENT_RESOURCES` until user-mode drained it.

New: the ring is a singly linked FIFO queue of 1024-record chunks allocated on
demand under `g_RingLock`. `RetainedChunks` (from `AEGIS_RING_SIZE`, 35
chunks = 35,840 record slots, ~16.9 MiB) is the steady-state pool budget;
finished head chunks go to `FreeList`, any spare above the retained budget is
freed with `ExFreePoolWithTag`, and `AllocatedChunks` (active + spare) is
capped at `MaxChunks` (139 chunks = 142,336 records, ~67.2 MiB). On cap or
`ExAllocatePool2` non-paged exhaustion the write increments `DroppedEvents`
and returns failure exactly as before. `GET_STATS.capacity` reports the
max-chunk ceiling, `usedBytes = UsedRecords * 472`.

## Why

The live window `e5-soak-20261217-postboot` (deployed `9c7ff59` bundle
`02f1f19c`) lost 5,961 records in one resume burst after a ~10 h host
suspend/hibernate, with every other loss counter 0, and the daemon went
DEGRADED. With 35,544 buffered + 5,961 refused, the burst exceeded 41,505
write-intent records before the reader drained them. See
[`SOAK-FAIL-20261219.md`](SOAK-FAIL-20261219.md).

## Invariant

1. FIFO order is preserved across chunk growth and recycling.
2. Every record accepted by `AegisRingWriteEvent` is returned by
   `AegisRingReadEvents` exactly once, before later records.
3. Every refused write increments `DroppedEvents`; no silent loss.
4. `AllocatedChunks <= MaxChunks`; spare chunks retained <= `RetainedChunks`;
   `Destroy` frees every owned chunk and leaves no live allocations.
5. All ring state is touched under `g_RingLock`; `Destroy` clears
   `g_RingActive` before freeing.

## Build / test result

- `python -X utf8 -m pytest tests/release/test_minifilter_ring.py
  tests/release/test_driver_sources.py tests/release/test_vr_truth.py -q`
  -> 21 passed (ring/driver/truth subset); after the `Windows-Verified` rule (`c9632e5`)
  the combined target `tests/release/test_minifilter_ring.py
  tests/release/test_driver_sources.py tests/release/test_release_board.py
  tests/release/test_vr_truth.py -q` -> 55 passed. The ring harness compiles the real
  `aegis_minifilter_comm.c` storage functions with `-DAEGIS_RING_HOST_TEST`
  against a minimal host `<fltKernel.h>` stub and passes 5 cases: basic
  FIFO/stats; 45,000-record resume-storm burst with zero drops; interleaved
  read/write chunk recycle FIFO; 143,000 writes hitting the hard cap with all
  refused writes counted (142,336 accepted / 664 refused); ring-control and
  growth allocation failure counted as drops, not silent loss. The driver
  sources are also parsed by the WDK syntax-only test in
  `test_driver_sources.py`.

## Not proven yet

- No WDK `.sys` rebuild has been recorded at this source; no driver was
  test-signed, installed, loaded or unloaded on the Windows host.
- The design is still capacity-capped (~3.4x the measured burst) and has no
  suspend/power callback; a larger resume storm can still overflow and will be
  counted, failing the 0-loss budget.
- Host E5, clean-host preflight, owner signature and a fresh 24 h soak are
  required before claiming the fix or closing `soak_24h`.

## Rebaseline

- Source commit `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` is the build source;
  `python tools/rebuild_truth.py` re-stamped the truth maps at `73dfa91` and
  `python tools/truth.py verify` reports `TRUTH_VALID`.
- The live soak window `e5-soak-20261217-postboot` remains FAILED/latched on the
  deployed `9c7ff59`/`02f1f19c` bundle (latest recorded
  `check-20261219-143902.json`: FAIL at 47.66/24.0 h, `minifilter_ring_dropped`
  5961 > budget 0); implementing this patch did not alter host state, the latch or
  any loss budget.

## Rollback

Revert `drivers/minifilter/aegis_minifilter.h` and
`drivers/minifilter/aegis_minifilter_comm.c` to the fixed 16 MiB ring commit
`4bbac96`, rebuild/reinstall the prior test-signed driver, and restore the
covering docs. No host state was changed by this patch.
