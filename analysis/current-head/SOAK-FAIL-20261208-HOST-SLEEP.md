# Soak window 2026-12-08 — FAIL caused by host sleep (read-only diagnosis)

**Status: FAIL, latched at 2026-12-09T14:13:30.** The armed window for build
source `a03cc3f` is void. Nothing here is a PASS and nothing here closes the
`soak_24h` gate. The owner-maintained
[`SOAK-WINDOW-20261208.md`](SOAK-WINDOW-20261208.md) stays as the owner wrote
it; this note only records what the captured artifacts show.

## What the window recorded

| Time | Verdict | Elapsed | `minifilter_ring_dropped` | Daemon |
|---|---|---|---|---|
| 2026-12-08T16:42:10 | IN_PROGRESS | 0.01 h | 0 | RUNNING |
| 2026-12-09T03:25:21 | IN_PROGRESS | 10.73 h | 0 | RUNNING |
| 2026-12-09T14:13:26 | FAIL | 21.53 h | **4870** | DEGRADED |
| 2026-12-09T15:45:22 | FAIL | 23.06 h | 4870 (flat) | DEGRADED |

Every other counter stayed at 0 for the whole window: `queue_dropped_total`,
`nose_frames_dropped`, `nose_frames_rejected`, `nose_pipe_errors`,
`pipeline_processing_errors`, `minifilter_pipeline_dropped`, `shed_overload`.
No SCM restart was recorded, and the daemon uptime grew continuously
(21.57 h at the failing check), so the daemon did not restart.

## Why it failed

The host suspended itself. The System log has `Kernel-Power` 42 (entering
sleep) at `2026-12-09T03:28:49` and the resume events at `2026-12-09T14:07:26`
(`Kernel-Power` 566 / 1). The soak monitor also stops writing checks at
`03:25:21` and writes its next check at `14:13:26`, a 10.8 h gap that matches
the sleep.

The 4,870 drops are one burst, not a leak: the counter was 0 at 03:25, 4,870 at
14:13, and stayed exactly 4,870 for the next 1.5 h while the pipeline kept
running. [The minifilter counts a drop when its 4 MiB ring has no room for a
472-byte record](../drivers/minifilter/aegis_minifilter_comm.c#L85): once the
ring is full, `DroppedEvents` increments and the caller gets
`STATUS_INSUFFICIENT_RESOURCES`. A user-mode reader that is not running during
the resume storm therefore turns a burst into counted loss.

The daemon then reported `DEGRADED`, because the driver-lifetime counter
(4,870) exceeds the internal loss budget (3,500). The window's own budget is 0,
so the first nonzero sample is a fail by rule.

## What this does and does not prove

- It does not show a source regression between `a03cc3f` and `d775b4f`: the
  only nonzero counter appeared across a host suspend, and the source paths
  that feed the ring were not changed in that range.
- It does not qualify `a03cc3f` either. The window is void at 0 loss budget,
  and its verdict is not a PASS for any bundle.
- It shows the soak method must run on a host that stays awake. A suspension
  longer than the ring headroom will always be scored as loss.

## What the next window needs

1. A host that does not suspend for the whole window (set the standby timeout
   to never for the window, and restore it afterwards).
2. The signed current-source bundle installed, because a window qualifies only
   the bundle it measured. `release/T20-final/9a30b50` carries build source
   `d775b4f` and is signed.
3. The monitor present for the whole span: a gap in the check series is
   indistinguishable from a dead monitor, so a resumed host must re-check
   immediately and record the resume event.

## Boundary

No host action was taken to produce this note. It is E1/E2 inspection of
captured artifacts: the counters above are read from
`admin-evidence/e5-soak-20261208/check-*.json`, and the sleep times from the
Windows System log.
