# ADR-0015 — Making `soak_24h` zero-loss reachable: bound the ETW registry lane at the producer

**Status:** **PROPOSED — owner decision required.** No code is written against
this ADR. The options change different things (which rows exist, where they
queue, how fast they drain, or how backpressure is counted), so the choice is a
product decision, not an implementation detail.
**Date:** 2026-12-01
**Measurement:** `soak_2h_diagnostic` (2026-11-30T22:13:01 → 2026-12-01T00:51:37,
PASS, zero drops) and `soak_8h_diagnostic` (same T0 → 2026-12-01T06:25:40, FAIL,
3,817 drops), both on build source `87a038b`, installed daemon
`E4A5B83A045DF35C8FA4C7CD0A959E7D718E14908BAA75706487BDA36A493AF4`,
`D:\aegis-tmp\soak-evidence\soak2h-diagnostic-20261130-2211\`.
**Related:** ADR-0010 (host telemetry admission), ADR-0012 (FIM ingress volume),
ADR-0014 (Q-LOSS ingress isolation), gap `GAP-QLOSS-ISOLATION-002`, issue #29.

---

## Context

### The gate is zero-loss, and one overrun is fatal

`release/release-status.json` records the `soak_24h` pass criterion as "at least
24.0 h with `problems=[]` and **zero** loss/shed/drop counters in the recorded
window only". `tools/host_soak_check.py` fails the window on any positive delta
and on a `DEGRADED` health state; the daemon latches `DEGRADED`
(`reason=data_loss_observed`, `recovery_state=NOT_RECOVERING`) for the life of
the process, so a single shed ends the window until the process is restarted.

### What actually fails, measured

| Fact | Value |
|---|---|
| Window | 8.21 h, one process generation (`process_generation_ms` unchanged) |
| Events pushed | 3,321,395 |
| `queue_dropped_total` | 0 → **3,817** (`loss_budget` 0) |
| All drops | `capture_etw` / `reg_change` via `source_quota_shed` |
| ETW registry share of all events | 3,001,583 / 3,321,395 = **90.4 %** |
| `reg_create` / `reg_set` | 2,938,553 / 66,847 |
| ETW prefilter (`predecode_dropped`) | 383,503,215 |
| `file_write` / `file_write_filtered` | 1,730,066 / 1,730,066 (100 % filtered) |
| `name_delete_filtered` | 573,660 |
| ETW registry pre-ingress filter | **none** |
| `source_occupancy_cap` / `depth_peak` | 7,168 / 7,171 |
| Non-ETW loss | nose 0, minifilter ring 0, pipeline 0, `shed_overload` 0 |
| Same counters at +2.64 h | all 0, health `RUNNING` |

The 2 h window passing and the 8 h window failing is the useful part: the lane
is not continuously overloaded, it **overruns during a burst**. Total volume is
0.1 % of the prefiltered firehose, so this is a marginal burst excess against a
7,168-slot share, not a 10× flood.

### The target is reachable on this host

`analysis/current-head/SOAK-PASS-466A226-20261122.md` records a real owner-run
**36.52 h** window on this host with `queue_dropped_total` 0, `shed_overload` 0,
`problems=[]`, one process generation. Zero loss for 24 h is therefore not an
impossible criterion; the current build/workload combination reaches the lane
ceiling where that window did not.

### Why the registry lane cannot be filtered the way deletes were

ADR-0014 option A filters `NameDelete` by asking "does this path match a
kernel-file rule"; a row that matches no rule path cannot carry a rule id.

That question has no cheap analogue for registry rows:

- source selects the rule layer (`src/pipeline/event_processor.zig:208-219`):
  `capture_etw` → `kernel_process`, `capture_registry` → `kernel_file`;
- an ETW `reg_change` carries the raw TLV as payload, including key and value
  text (`src/pipeline/telemetry_threads.zig:531-550`; TLV kind 4 is the key,
  `src/windows/etw_realtime.zig:996`);
- the `kernel_process` layer (R2001–R2005: `mimikatz`, `svchost.exe`,
  `IEX|DownloadString`, `certutil`, `procdump`) matches those bytes by substring.

So any registry row can, in principle, carry a rule id, and a path-prefix
whitelist would change the match set. Any volume reduction that claims otherwise
is a silent loss of detection.

### Consumers that do not care about the row

Host telemetry is excluded from correlator, threat tracker, policy/action and
XDR identity (`event_processor.zig:52-54, 518, 592`). Every row still pays the
forensic append (`:688-696`) and the anomaly EWMA (`:502-511`).

## Options

### A. Producer-side match-preserving aggregate for the ETW registry lane

In the ETW callback, run the **same** `kernel_process` automaton over the
registry payload before enqueueing. A row that matches is enqueued unchanged. A
row that matches nothing is folded into one aggregate record per window carrying
the count, top-N key prefixes and one sample key — the mechanism already used
for deletes (`g_delete_agg`, `telemetry_threads.zig:350-464`).

- Cuts the 90 % lane while leaving the rule-carrying set unchanged **by
  construction** (the gate is the automaton itself, not a proxy for it).
- Requires the producer thread to see the loaded pattern set. Two shapes:
  read-only pattern snapshot handed to the capture thread, or the automaton
  owned by the pipeline and queried through a lock-free read. Both are real
  structural work, not a 10-line patch.
- Cost: C++/Zig + counters + aggregate + tests, then build, signature, 24 h soak.
- Risk: forensic granularity for unmatched registry rows is traded away and must
  be stated in the release notes (same trade ADR-0014 already accepted for
  deletes).

### B. A dedicated bounded queue for the registry lane

ADR-0010 records this as the open decision it did not authorise: "separate
queues per class … larger structural changes than this ADR authorises; they are
recorded as the open decision".

- Registry churn then cannot consume ETW's share or another sensor's share.
- Does not by itself reduce volume: the lane can still overflow its own queue, so
  this is a companion to A, not a substitute.

### C. Raise the drain ceiling (narrow the forensic hash span)

ADR-0014 measured the mandatory per-record pass at ≈4.2 µs (2,387 ns SHA-256 +
1,792 ns CRC32 + 50 ns memset) against a 16.4 µs append. Narrowing the hashed
span to header + payload is the only change with a ~14× lever, and it is a
**format and integrity-contract change**: coverage-version byte, `verifyRecord`,
`verifyHashChain`, `replay_verifier`, golden vectors, its own ADR.

- Semantics-neutral for detection, which makes it the safest detection change.
- Does not bound burst amplitude, only raises the ceiling by an unmeasured
  amount until measured.

### D. Honest backpressure using the ETW session's own `EventsLost`

Pacing the callback was rejected earlier because the helper exposes no
`EventsLost` counter, so a pause converts counted queue loss into uncounted
kernel loss. The C++ ETW adapter can surface `EVENT_TRACE_PROPERTIES.EventsLost`
(and the per-session lost-event counter).

- Turns backpressure into an attributed, bounded signal instead of silent loss.
- Cost: C++ adapter + Zig counter + a new published counter; no detection change.

### Rejected

- **More queue slots / larger per-source cap.** ADR-0010: the measured deficit
  needs ~36× the queue (~950 MB) and the 7,168 share is the pairwise isolation
  guarantee itself (`WORKING_HOST_TAIL / 2`).
- **Batched forensic append.** ADR-0014 measured ~1 % (50 ns of 4,200 ns).
- **Lowering the loss/shed budget, or accepting a loss envelope.** Moves the
  gate instead of the system; not proposed.

## Recommendation

**A first, measured, with D as the next follow-up in the same batch.** A is the
only option that reduces the lane without touching what detection can see, and
its gate is the automaton rather than a hand-written path list, so the "match set
unchanged" claim is checkable. B is only justified if, after A, the residual
burst still exceeds the share. C stands on its own merits but is a crypto-
contract change and should not be bundled into a soak-driven slice.

Before any of them: **record where the burst happens.** The current artifacts
cannot say when the 3,817 rows were refused — `queue.stats` has no shed
timestamp, the AEGIS logs contain no shed record, the System log was empty
between 00:51 and 06:25, and `health.last_transition_ms` still carries the
process start. Without per-shed attribution (first/last shed time, depth at shed,
per-kind counts) option A cannot be shown to have fixed anything.

## Acceptance criteria (for whichever option is chosen)

1. Same stimulus, same window length: total queue drops and `shed_overload`
   strictly below the 8 h baseline (3,817 / 0), with zero preferred.
2. Detection unchanged: a registry value containing each `kernel_process`
   pattern still raises the same rule id; a registry storm with no matching
   payload yields one aggregate row plus counters and **zero** queue drops.
3. Every suppressed row is counted in a counter visible in `queue.stats`
   (`etw_reg_filtered_total`, `etw_reg_aggregate_events`), never silent.
4. A 24 h soak on the new build with the unchanged gate budgets
   (`--loss-budget 0 --shed-budget 0`) passes with no restart and no `DEGRADED`.
5. Disk stays bounded: no growth beyond the rotating caps (below), no write to
   `C:\Windows\System32`.

## Disk and ceiling budget (independent of the option chosen)

| Surface | Bound | Mechanism |
|---|---|---|
| `D:\AEGIS\logs\alerts.ndjson` | 100 MB × 7 rotations | alert rotation (`src/forensic/alert_log.zig`) |
| `D:\AEGIS\logs\aegis_core.ndjson` | measured 2.5 MB in 8.2 h | line-level core log |
| Forensic ring | static memory, 4 KiB × slots | not on disk |
| C: fallback | none | `src/core/log_paths.zig` is a single hardcoded `D:\AEGIS\logs` |
| Legacy `C:\Windows\System32\logs\alerts.ndjson` | 1,557,285,353 B, inert | owner reclaim only |

## Consequences

- If A is chosen, the forensic record for a registry storm becomes one aggregate
  row plus the matching rows; the raw unmatched lane is no longer replayable.
  That must be stated in the release notes.
- The gap stays **open** until the chosen option is implemented, measured and
  soaked. This document does not close it and does not change any gate, budget,
  threshold or waiver.
- `soak_24h` remains OPEN and the board remains 5/6 PASS — NOT SHIPPABLE while
  this is proposed.
