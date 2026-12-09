# Soak window 2026-12-09b — armed record (build source `b3a08d0`)

**Status: IN_PROGRESS.** Nothing here is a PASS. `soak_24h` closes only when this
window reaches 24 h with zero budget violations and its own artifacts say so.

## Why this window exists

Two windows failed for the same measured reason: the minifilter reader drained
about 226 rows/s because it slept 50 ms after every empty pull, while the
producer ran slightly faster. The 4 MiB ring failed after 4 s of deficit (12-08)
and the 16 MiB ring after 14 min (12-09). The cause and the numbers are in
[`SOAK-FAIL-20261209-DRAIN-DEFICIT.md`](SOAK-FAIL-20261209-DRAIN-DEFICIT.md).

`DRAIN-CADENCE-001` (`b3a08d0`) removes that ceiling: 5 ms idle wait while data
is arriving, 50 ms only after 20 empty pulls in a row, and
`interruptibleSleep()` now honours a 5 ms request instead of rounding it up to
50 ms. `src/capture/minifilter_reader.zig`.

## What was verified before arming

- `zig build` and `zig build test` exit 0.
- A controlled 5,000-file churn on this host produced 5,500 minifilter rows,
  all drained: `dropped +0`, `pipeline_dropped +0`, `pace_waits 0`
  (`aegisctl queue --json`, 2026-12-09T17:40).
- The evidence directory ACL was hardened first
  (`scripts/harden_evidence_acl.ps1`): `Authenticated Users` and `Users` now
  have read-only access to `D:\AEGIS\logs`. Before, both had Modify, so any
  signed-in user could alter the evidence this window produces.

## What was deployed

- Build source `b3a08d0`, records `71bf37b`.
- Deploy evidence: `admin-evidence/deploy-bundle-20261209-173609/deploy.json`
  (`source_commit=b3a08d0`, `state RUNNING`, `degraded False`,
  `ring_dropped 0`, `queue_dropped 0`, `shed 0`, non-loopback sensor).
- Runtime `aegis_nids.exe` SHA-256 `952E7285AB9EDDFBFAC61204CE6303A3F5E6FBDD83C8A536029B65BF2DDCC4E1`
  (5,388,800 bytes); `aegis_pep.dll` `854B9839…`.
- Driver unchanged from the 16 MiB image: `C1CFA83D0B0B5A42C816A5146A31FB08184749DBCEC60A464B20494DF4AA7B73`.
- `<install>\manifest.json` regenerated: 16 artifacts, `build_source_commit=b3a08d0`.

## Arm

- Start and baseline: `admin-evidence/e5-soak-20261209b/soak-start.json`
  (`IN_PROGRESS`, `soak_start=2026-12-09T17:41:08`, every counter 0),
  `soak.baseline.json`.
- Monitor: task `AegisSoakMonitor_20261209b`, every 20 minutes, running
  `admin-evidence/e5-soak-20261209b/soak-monitor.ps1` (checker → fail-closed
  guard). The failed window's task `AegisSoakMonitor_20261209` was removed, so
  one monitor owns one window.
- Host sleep stays disabled for the window (`standby-timeout-ac 0`,
  `hibernate-timeout-ac 0`; original values in
  `admin-evidence/e5-soak-20261209/power-before.txt`).

## Close procedure (after 24 h)

```powershell
python tools\host_soak_check.py --start 2026-12-09T17:41:08 --hours 24 `
  --loss-budget 0 --shed-budget 0 `
  --baseline admin-evidence\e5-soak-20261209b\soak.baseline.json `
  --json admin-evidence\e5-soak-20261209b\soak-24h-final.json
$env:AEGIS_RELEASE_TRUSTED_PUBLIC_KEY = '<the key printed by tools\sign_release.py>'
python tools\final_audit.py
```

## Boundary

Install and drain-rate evidence are E5. A 24 h endurance claim is not made and
cannot be made before the close procedure produces its own artifact.
