# SOAK WINDOW DISPOSITION — e5-soak-20261215 (Phase 1 close-out, 2026-12-17)

**Window:** start 2026-12-15T16:34:00+07 · evidence frozen T0 2026-12-16T16:59:24Z · quiesced 2026-12-17 ~01:14+07 · **VERDICT: CONTRACT-VOID (checker-PASS recorded, official closure never achieved)**

## The two honest halves of this window
1. **Counter-level evidence (TESTED/VERIFIED):** the checker (`host_soak_check.py`) returned
   verdict PASS with exit 0 from the 24.33h mark onward — zero problems, every loss counter
   delta 0, daemon uptime continuous (no restart since the 16:34:00 deploy). Last quiesced
   check: `check-20261217-005402.json` (verdict PASS, elapsed 32.33h).
2. **Monitor-contract level (FAILED/VOID):** the fail-closed guard latched EVERY cycle after
   2026-12-15 16:24 (root cause: re-arm reused the prior window's `failure-latch.json`;
   guard reason: "failure latch does not identify the active soak window" — pinned by
   `tests/tools/test_soak_monitor_guard.py`). `soak-24h-final.json` was **never written**;
   no `SOAK PASS` line ever occurred. Per §5 vocabulary: this window can never be cited as
   an official fail-closed soak closure.

## What stopped the monitor
- The 20-minute relauncher: an elevated/SYSTEM-context wrapper invoking
  `monitor-launch.cmd` with CWD=C:\Windows\System32 (fire evidence:
  `C:/Windows/System32/neutralized-fires.log` — "Thu 12/17/2026 1:14:01.50 monitor-launch
  invoked (NEUTRALIZED - no action)"). No scheduled task and no enumerable process matched
  (elevated identify sweep: 0 soak processes between cycles) — wrapper identity NOT VERIFIED;
  its firing point was neutralized instead: `monitor-launch.cmd` → no-op, original preserved
  at `freeze/monitor-launch.cmd.original` (hash-anchored).
- Stop attempts on the process itself: elevated run 1 aborted (identity mismatch: script
  self-matched its own invocation chain — corrected in v2), v2 aborted (root PID was the
  agent's own shell — self-match), v3 identify-only sweep found 0. No AEGIS service or
  daemon process was ever touched.

## Integrity guarantees
- `freeze/evidence-manifest-T0.sha256` (immutable, committed 631b516)
- `freeze/evidence-manifest-poststop.sha256` — prefix property VERIFIED
  (live monitor.log == snapshot + exactly 1,094 appended bytes / 9 lines: the 00:14 and
  00:54 cycles; nothing else moved)
- No historical artifact was overwritten, renamed, or deleted.

## Remediation path (owner-approved sequence)
Fix the arm script to give every new window a UNIQUE latch path and OutDir, then start a
FRESH window (new ID, new dir, new latch) under the unchanged fail-closed guard; the fresh
window's official closure (soak-24h-final.json + SOAK PASS line) is the only acceptable
evidence for the soak gate going forward.
