# Soak window 2026-12-09 — superseded record (build source `0954086`)

**Status: VOID / TERMINATED BY OWNER AUTHORIZATION.** Nothing in this file is a
PASS. The gate `soak_24h` stays OPEN for current source `86b4d2a`.

Closure record: [`SOAK-VOID-20261211.md`](SOAK-VOID-20261211.md). The original
deployment, baseline, monitor output and counter evidence below are preserved
as historical records and qualify only the named `0954086` bundle.

## Why a new window

The 2026-12-08 window is void: the host suspended for 10.6 h, the 4 MiB
minifilter ring filled on resume, and 4,870 records were refused before the
first check after the wake
([`SOAK-FAIL-20261208-HOST-SLEEP.md`](SOAK-FAIL-20261208-HOST-SLEEP.md)). The
ring is now 16 MiB (`RING-HEADROOM-001`, commit `0954086`,
[`PATCH-RING-HEADROOM-001-20261209.md`](PATCH-RING-HEADROOM-001-20261209.md)),
and the host no longer suspends.

## What was deployed

- Build source `0954086`, records `e19456e`. Signed tree
  `release/T20-final/e19456e` (`SHA256SUMS` signed with ed25519, digest
  `A177B0AA15F28E9E…`).
- Deploy evidence: `admin-evidence/deploy-bundle-20261209-161411/deploy.json`
  and `admin-evidence/redeploy-20261209-161401/redeploy.json`.
- Test-signed minifilter installed at `C:\Windows\System32\drivers\aegis_minifilter.sys`,
  11,752 bytes, SHA-256 `C1CFA83D0B0B5A42C816A5146A31FB08184749DBCEC60A464B20494DF4AA7B73`
  (unsigned build image `91080578…`; the 4 MiB predecessor was `DA36F42C…`).
  Certificate: `CN=AEGIS Test Signer` (`60B05537FEB7A40D6F6624FF5C005C09DC245A63`),
  machine-root trusted.

| Artifact | SHA256 |
|---|---|
| `runtime/aegis_nids.exe` | `279823CB604C5B87F4A9ADE41291A4702D578ADB206C2369CC6CE8417D6C43BA` |
| `runtime/aegis_pep.dll` | `DB3D2187EC3512E43C251358BED937D65FA034B042DD18AC009E3EB2C0D06904` |
| `runtime/aegis-nose.exe` | `DB913F7171EACE31A30FC104EF575D260BF7C15074DEF912128EF923479107D4` |
| `runtime/sec_monitor.dll` | `D0727B9127E616C61229FCEF7290434DBCA9472A2FF8715FA2B930E42F7B45A6` |
| `runtime/aegis_etw_helper.dll` | `4CC368D23AB71CE28EF415A081ED1EE3219F270EF14F2DEE4043DFDDBA267C43` |
| `runtime/aegis_fim_helper.dll` | `DD3C74EE233CD1459DD443D58D5CB6EBE7E8CA0986E27AF461E15C247D2BCF13` |
| `runtime/aegis_wfp_user.dll` | `764DC973025EC2D134F34847E0653DCAEB81F1663BCF958743CC0EB9B0F19241` |

`<install>\manifest.json` was regenerated from the installed bytes and reports
16 artifacts with `build_source_commit=0954086`. The deploy script refused to
finish unless the sensor was bound to a non-loopback interface with every loss
counter at zero; its own report says `service Running state RUNNING degraded
False`, `ring_dropped 0`, `queue_dropped 0`, `shed 0`.

## Arm

- Baseline and start artifact:
  `admin-evidence/e5-soak-20261209/soak-20261209-start.json`
  (`IN_PROGRESS`, `soak_start=2026-12-09T16:14:27`, all four services
  RUNNING, every counter absolute and delta 0).
- Monitor: task `AegisSoakMonitor_20261209`, every 20 minutes, running
  `admin-evidence/e5-soak-20261209/soak-monitor.ps1` (checker → fail-closed
  guard, latch file `soak-20261209.latch.json`).
- Host sleep was disabled for the window (`standby-timeout-ac 0`,
  `hibernate-timeout-ac 0`); the previous values are in
  `admin-evidence/e5-soak-20261209/power-before.txt` and the restore steps in
  `RESTORE.txt`. A suspend during a window is what voided the last one.

## Close procedure (after 24 h)

```powershell
python tools\host_soak_check.py --start 2026-12-09T16:14:27 --hours 24 `
  --loss-budget 0 --shed-budget 0 `
  --baseline admin-evidence\e5-soak-20261209\soak-20261209.baseline.json `
  --json admin-evidence\e5-soak-20261209\soak-24h-final.json
$env:AEGIS_RELEASE_TRUSTED_PUBLIC_KEY = 'VC391xIiFu+pztlUMOTGlrpJpOu95cOu1YxI70Sf9Jo='
python tools\final_audit.py
```

Then restore the power settings and delete the monitor task.

## Boundary

This is a host deployment at E5 for the install step only. It proves the bundle
installs, the driver loads and starts, and the counters open at zero. It does
not prove 24 h of clean operation, so `soak_24h` stays OPEN and the release
stays NOT SHIPPABLE until the close procedure above produces its own evidence.
