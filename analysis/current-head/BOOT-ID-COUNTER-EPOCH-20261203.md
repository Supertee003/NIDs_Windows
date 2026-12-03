# BOOT-ID-001 — process boot identity and per-boot counter semantics

**PATCH-ID:** `BOOT-ID-001`  
**FLOW-ID:** `OBS-HEALTH-001`  
**TARGET HEAD:** `641e779`  
**FINAL HEAD:** `0f290e1f223a9e8d6db6f5ecf33a205fd1be4b60`

## Problem

Every health/metrics counter in the daemon is in-memory and per-process, but no
surface named the process epoch. An operator or collector that samples
`queue.stats` or `health` across a restart cannot tell a genuine drop from a
counter that went back to zero, and runbooks could only say "counters reset on
restart" in prose.

## Scope and contract

- `src/pipeline/runtime_state.zig` gains one boot identity: `g_boot_id`,
  `g_boot_started_ms`, and `initBootIdentity()`. The first caller wins, so a
  later call cannot re-baseline live counters. `bootId()` stamps on first read,
  so no surface can publish an unlabeled `0`.
- `counterDelta(prev_boot, cur_boot, prev, cur)` returns `null` when the boot
  changed or the counter moved backwards; that `null` is the caller's signal to
  re-baseline instead of publishing a negative or fabricated delta.
- `queue.stats` now leads with `boot_id`, `boot_started_ms` and `uptime_ms`
  (additive keys only; every pre-existing key and ordinal is unchanged).
- `health` (core component) carries `boot_id` next to `pid` (additive).
- `src/daemon.zig` stamps the identity at startup, after the loss-budget read
  and before the control pipe serves, and logs `boot identity: id=...`.

Canonical event wire layout, queue ordinals, authority, and the detection-only
posture are untouched. No counter was made persistent and no host effect exists.

## Semantics (the contract readers must follow)

1. Counters are monotonic only within one `boot_id`.
2. A reader that samples twice must treat `prev.boot_id != cur.boot_id`, or any
   counter decreasing, as a reset: discard the baseline, do not emit a delta.
3. `uptime_ms` is milliseconds since the boot stamp, clamped at 0; it is not a
   wall-clock timestamp and does not replace `last_event_ms`.
4. `boot_id` is a truncated nanosecond stamp with bit0 forced to 1. It is
   unique per process start on a host, not a cryptographic identifier and not a
   replacement for the PID or the release build hash.

## Verification evidence

- `zig build test --summary all`: **PASS**, `3344/3354` passed, `10` skipped,
  `8/8` build steps succeeded (`run test` 2111 passed / 10 skipped, `run test`
  1233 passed). The new `boot identity` unit test and the extended
  `queue.stats` parse test are included.
- `zig build`: **PASS**, `zig-out/bin/aegis_nids.exe` produced (5267968 bytes).
- `python -m pytest tests/runtime/test_health.py tests/tools/test_aegisctl_queue.py tests/tools/test_web_dashboard.py -q`:
  **69 passed** (health required-field checks, queue snapshot, dashboard
  snapshot).
- Not run: a live daemon restart against the installed service. That is an E5
  operation (install/restart) and was not performed.

## Evidence level and boundary

**E2** (unit test proof plus production build). The fields are additive and
pinned by tests; no Windows host verification is claimed for the new keys. The
installed v2.0.0 runtime does not carry them until a new build is deployed.

## Invariants

- One writer of the boot stamp; first caller wins.
- `boot_id` is never 0 on a published surface.
- No existing `queue.stats`/`health` key is renamed or removed.
- No canonical event, queue ordinal, authority, or enforcement change.

## Rollback and remaining risk

Rollback is the three source edits plus the two tests; no binary or host state
was changed. Remaining risk: consumers that compute deltas without checking
`boot_id` still need updating, and the live restart behavior stays unproven
until an approved E5 window.
