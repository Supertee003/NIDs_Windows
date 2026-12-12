# Soak window e5-soak-20261211 — VOID by host reboot — 2026-12-12

**Disposition:** `VOID — HOST REBOOT MID-WINDOW (environment event, not a software verdict)`
**Voided window:** `e5-soak-20261211` (ARMED 2026-12-11T18:54:04, deploy source `bc213cce3a7a033585d4d52ead690e4c8847673b`, runtime SHA-256 `53A04449659D8E4BC9F3DFF4CDFB6AE473EEC21E4BF34E54C7D5ED87E0DB3267`)
**Current repository source:** `cce04cee0b435dd46862a4861e9fba7eda6a9ecf` (PATCH-NETWORK-PARITY-SOAK-NEXT-001; repo-only during the voided window)

## What happened

| Time (local, 2026-12-12) | Event |
|---|---|
| ≤ 06:28 | Last pre-reboot check: `check-20261212-061503.json` uptime 12.82 h, verdict IN_PROGRESS, zero loss/shed deltas, no problems |
| **06:29:43** | **Host rebooted** — System event log Id 6005 "The Event log service was started" at 06:29:52; `Win32_OperatingSystem.LastBootUpTime = 06:29:43`. Same window: app-service installs/churn (Claude/Codex desktop service installs 06:30:49, Google update timeout 06:31:55) — machine-level maintenance, unrelated to AEGIS |
| 06:30:33 | `aegis_nids.exe` process re-created by the SCM at boot (PID 20492); all four services (`AegisNids`, `AegisAggregator`, `AegisWfp`, `AegisMinifilter`) came back RUNNING |
| 06:35:03 | First check inside the new boot: `check-20261212-063503.json` — daemon uptime 0.07 h vs soak elapsed 11.68 h → **FAIL**, problems: "daemon uptime is shorter than the soak (process restarted mid-soak)" and "daemon process generation changed inside the window (1796984990769 -> 1797031833418): counter deltas are meaningless" |
| 06:35:08 | Guard first-failure latch written (`failure-20261212-063508.json`); every subsequent check is FAIL-latched |

## Disposition reasoning

1. **Not a software fault.** The daemon did not crash, hang, or restart on its own: the operating system rebooted. Post-reboot all services are RUNNING and the fresh-start counters show zero loss and zero shed (queue/minifilter ring/pipe all clean). No software verdict — PASS or FAIL — can be drawn from this window about the bundle's 24-hour stability.
2. **The latch worked as designed.** The fail-closed guard refused to let a post-reboot clean-looking counter stream masquerade as soak progress: generation change invalidates counter deltas, so the window is honestly FAIL and cannot be cleared by later samples. This is exactly the first-failure-sticky behavior pinned by `tests/tools/test_soak_monitor_guard.py`.
3. **No raw evidence deleted or rewritten.** All 56+ check files, the failure latches, `soak-start.json`, and the baseline remain in place under `admin-evidence/e5-soak-20261211/` and `C:\Temp\aegis_soak_monitor\`. This window's artifacts stay valid as proof of what they observed; they do not close `soak_24h` for any source.
4. **Phase 0 was respected.** No build was installed or loaded during the window; the reboot was host-initiated. The repository source advance to `cce04ce` is repo-only and untouched the host.

## Required next gate (owner)

The 24h soak remains the last release gate and is now OPEN with no armed window:

1. Let the voided window's task expire (`AegisSoakMonitor_20261211` self-closes at ≥ 24 h; it can also be removed earlier by the owner — removal is an owner action, not performed here).
2. Build and deploy a fresh canonical bundle from the current source `cce04ce` (the #50/#51/#52 fixes are in that tree and have never been host-qualified).
3. Arm a new soak window per `admin-evidence/e5-soak-20261211/arm-soak-20261211.ps1` pattern (new `e5-soak-<date>` directory, new `AegisSoakMonitor_<date>` task, new baseline), and keep the machine from rebooting for the window (suspend Windows Update / maintenance if needed).
4. The E5 re-qualification rows that referenced the bc213cc bundle also need re-proving against the new candidate (E5-18/19/21 remain NOT_PROVEN).

Release stays **NOT SHIPPABLE**; `soak_24h` is OPEN.
