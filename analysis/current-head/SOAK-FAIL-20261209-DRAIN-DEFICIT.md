# Soak window 2026-12-09 — FAIL at 0.68 h (sustained drain deficit)

**Status: FAIL.** The window that was armed at `2026-12-09T16:14:27` for the
`0954086` bundle failed at `16:55:03`. This is not a burst problem and a bigger
ring does not fix it.

## What the artifacts say

| Time | Verdict | `minifilter_ring_dropped` |
|---|---|---|
| 16:30 (manual read) | OK | 0 |
| 16:55:03 | FAIL | 41,349 |

From `aegisctl queue --json` at the failure:

```
minifilter: {state: ok, reads: 52,257, ring_written: 543,453, rows: 543,471,
             dropped: 41,349, pace_waits: 24,808, pipeline_dropped: 0}
queue:      {depth: 0, depth_peak: 14,333 of 15,360, pushed: 1,441,722,
             dropped_total: 0, shed: 0}
```

## Diagnosis

The producer outran the reader by a small, constant margin, so the ring filled
slowly and then dropped steadily (~17 rows/s against ~226 rows/s drained).

- The reader is alive: `reads` and `rows` keep growing, `state: ok`.
- The pipeline never refused a row: `pipeline_dropped: 0`, `dropped_total: 0`,
  `shed: 0`. The loss is entirely in the kernel ring.
- The reader paused itself 24,808 times. `paceToShare()` waits up to 5 ms per
  record whenever its FIM share is near its cap. The queue reached depth 14,333
  of 15,360, so that share really was full: the pacing is doing what it was
  written to do.
- 4,870 drops (12-08) and 41,349 drops (today) have the same cause. The 16 MiB
  ring only moved the failure later: 8,886 records of headroom lasted ~4 s of
  deficit, 35,544 records lasted ~14 min.

So `RING-HEADROOM-001` treated a symptom. The defect is that the sustained
drain rate is below the sustained ingress rate for file/process telemetry: a
per-record 5 ms cap multiplied by a nearly-full source share costs about 5 % of
the reader's time, which is exactly the deficit measured.

## What a real fix needs (design decision, not a patch)

1. **Reduce ingress.** ADR-0012 (file-open debouncing / FIM aggregation) is the
   only lever that lowers the total. It is designed and not implemented.
2. **Raise the sustained drain.** Pace per batch with a hard per-batch budget
   instead of per record; today one record can cost 5 ms, so 554 records can
   cost 2.7 s of a single pull.
3. **Re-balance the share.** FIM's source share (7,680 of 15,360) caps its
   occupancy while the queue still had 1,027 free slots at peak, and pacing
   starts 256 slots before that cap.

Any of these is a source change, so it needs a build, a driver/daemon deploy
and a full new 24 h window.

## Boundary

No threshold was changed to make this pass. The window's own budget is 0 and it
failed at 0.68 h. `soak_24h` stays OPEN, the release stays NOT SHIPPABLE, and
nothing in this record is a PASS.
