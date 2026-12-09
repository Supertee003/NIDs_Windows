# Soak window 2026-12-08 — armed record (build source `a03cc3f`)

**Status: IN_PROGRESS.** Nothing in this file is a PASS. The gate `soak_24h`
stays OPEN until a real 24 h window closes clean against this build.

## Why this window exists

The previous live process generation was invalid for the gate: the runtime was
restarted at `2026-12-08T05:27:21` with no baseline recorded, and `degraded=true`
was sticky because the minifilter's driver-lifetime `DroppedEvents` counter
(`minifilter_ring_dropped = 5772`) exceeded the daemon's internal `loss_budget`
(3500). That counter is cumulative for the life of the driver, so a
service-only restart cannot clear it; only reloading `AegisMinifilter` does.
The 25.68 h PASS in `admin-evidence/e5-soak-20261206/` measured a different
build source and does not transfer.

## What was deployed

- Records commit: `f9a6c2d` (`origin/main`). Build source: `a03cc3f`
  (nose `ORPHAN-SENSOR-125`; the last commit that touched a runtime/build path).
- Deploy evidence: `admin-evidence/deploy-bundle-20261208-163855/deploy.json`
  (`source_commit=a03cc3f`, `service=Running`, `degraded=false`).
- Stage path: `D:\aegis-tmp\stage-final-20261208-163530`.

| Artifact | SHA256 |
|---|---|
| `aegis_nids.exe` | `1D0A233BF4F5472C44DD75DD65EDB8C50652FAFDAFE293C366ABC812C1259CF5` |
| `aegis_pep.dll` | `DB3D2187EC3512E43C251358BED937D65FA034B042DD18AC009E3EB2C0D06904` |
| `aegis-nose.exe` | `DB913F7171EACE31A30FC104EF575D260BF7C15074DEF912128EF923479107D4` |
| `sec_monitor.dll` | `9C7389842C4091717F6B5F6BA669BEB6C2F6B45FD75AE8E630736E7AA9F29DBE` |
| `aegis_etw_helper.dll` | `4CC368D23AB71CE28EF415A081ED1EE3219F270EF14F2DEE4043DFDDBA267C43` |
| `aegis_fim_helper.dll` | `DD3C74EE233CD1459DD443D58D5CB6EBE7E8CA0986E27AF461E15C247D2BCF13` |
| `aegis_wfp_user.dll` | `764DC973025EC2D134F34847E0653DCAEB81F1663BCF958743CC0EB9B0F19241` |
| `aegis_ipc.dll` | `838281DA1F06511BD07D4DD4D24A9FE55E94460D279E4F232FF4295A80D3B98C` |

`<install>\manifest.json` was regenerated from the installed bytes and now
describes 16 artifacts with `build_source_commit=a03cc3f`; the read-back hash
check in `tools/refresh_install_manifest.ps1` passed. Before this deploy the
manifest still described the 2026-12-05 image while the installed exe was a
different size, and the installed `aegis_pep.dll` was a 2026-11-19 image while
the daemon ran the 2026-12-07 Rust build.

Drivers: `aegis_wfp.sys` and `aegis_minifilter.sys` both `RUNNING`, both
`Get-AuthenticodeSignature` = `Valid` (test-signed integration build).

## Window parameters (what makes it a gate window)

- `soak_start`: `2026-12-08T16:41:48` (baseline captured at the same instant)
- `--hours 24`, `--loss-budget 0`, `--shed-budget 0` (ADR-0015 gate budgets)
- baseline: `admin-evidence/e5-soak-20261208/soak-20261208.baseline.json`
- at arm time: `degraded=false`, `runtime_state=RUNNING`, interface
  `2037579089` non-loopback, nose connected, and ring/queue/nose/shed counters
  all `0`
- monitor: `tools/soak_window_monitor.ps1` → `tools/ops_soak_monitor.ps1`
  (checker + `tools/soak_monitor_guard.py` + exclusive latch). Each run writes
  `check-*.json`, `soak-24h-final.json` on PASS, `failure-*.json` on FAIL, and
  appends to `monitor.log`.

  It is scheduled as the SYSTEM task `AegisSoakMonitor_20261208` (registered
  2026-12-08T17:03, first scheduled run 17:05:19, repeating every 20 min for
  26 h, `-Once` per run so a reboot does not lose the window). The task was
  armed about 24 min after the clock started, so those first checks were
  agent-side only; that is recorded here rather than hidden. Registering it, if
  it ever needs to be repeated:

  ```powershell
  $arg = '-NoProfile -ExecutionPolicy Bypass -File "D:\NIDs_Windows\tools\soak_window_monitor.ps1" ' +
         '-Start 2026-12-08T16:41:48 -Baseline "D:\NIDs_Windows\admin-evidence\e5-soak-20261208\soak-20261208.baseline.json" ' +
         '-OutDir "D:\NIDs_Windows\admin-evidence\e5-soak-20261208" -Hours 24 -LossBudget 0 -ShedBudget 0 -Once'
  Register-ScheduledTask -TaskName 'AegisSoakMonitor_20261208' `
    -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg) `
    -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) `
      -RepetitionInterval (New-TimeSpan -Minutes 20) `
      -RepetitionDuration (New-TimeSpan -Hours 26)) `
    -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
      -ExecutionTimeLimit (New-TimeSpan -Minutes 15)) `
    -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) -Force
  ```

## What voids this window

- any restart of `AegisNids`, any reload/stop of `AegisMinifilter`, any swap of
  the runtime/nose/PEP bytes;
- any non-zero loss/shed/reject/pipe-error delta against the baseline (the gate
  budget is 0, the daemon's own 3500 is not the gate);
- `degraded=true` at any check;
- a check whose `process_generation_ms` changes.

Because of that, nothing that restarts the service or the driver may run until
this window closes. The pytest files that stop the service
(`tests/runtime/test_harness_integration.py` and the `host_live` pair) must
wait for the close.

### What was run inside the window (read-only) and what is deferred

Everything that only reads the live daemon or runs in its own tmp dir was run
while the window was open, so the window is not an excuse for silence:

| Suite | Result inside the window |
|---|---|
| `tests/tools tests/contracts tests/forensics tests/docs tests/policy_signing` | 562 passed |
| `tests/release tests/security` | 698 passed |
| `tests/runtime` minus `test_harness_integration.py` | 322 passed, 23 subtests |
| `tests/cython tests/brain brain` | 92 + 88 passed, zero skips (Cython accelerator built locally) |
| `tests/wfp tests/integration tests/e2e tests/host_telemetry tests/ips tests/federation tests/lab tests/pep tests/typescript tests/adapters tests/vectors tests/reliability` | 190 passed, 2 errors |

Deferred until the close, with the reason each one cannot run now:

1. `tests/runtime/test_harness_integration.py` — stops and starts `AegisNids`
   (and one case runs a second core against the owned pipe: it returned
   `3221225781` / `0xC0000142` before the window, and that needs a live owner
   without a running soak to diagnose).
2. `tests/integration/test_e6_attack_burst.py::test_a_localhost_port_scan_is_captured_and_scored`
   and `tests/integration/test_e6_l4_scan_detection.py::test_a_syn_scan_is_tagged_by_an_l4_rule`
   — their fixture binds the sensor to `\Device\NPF_Loopback`, a privileged
   control verb that the Medium-IL suite is refused (`AUTH_DENIED`,
   `insufficient privilege`). It is not a skip by design, and running it
   elevated mid-window would move the capture interface off the non-loopback
   iface the checker records. Run both after the close, elevated.
3. The `host_live` pair — same service-touching class as (1).

## Close procedure (after 24 h)

```powershell
python tools\host_soak_check.py --start 2026-12-08T16:41:48 --hours 24 `
  --loss-budget 0 --shed-budget 0 `
  --baseline admin-evidence\e5-soak-20261208\soak-20261208.baseline.json `
  --json admin-evidence\e5-soak-20261208\soak-24h-final.json
$env:AEGIS_RELEASE_TRUSTED_PUBLIC_KEY = 'DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU='
python tools\final_audit.py --check
```

A 24 h soak here has no binary swap at either end (nothing was pinned and
restored, because nothing changed), so the "restore" question is answered by
hash, not by a restore step. Before the final check, hash the installed bundle
and compare it with the stage hashes in this document:

```powershell
Get-FileHash 'C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe',
  'C:\Program Files\AEGIS NIDS\runtime\aegis_pep.dll',
  'C:\Program Files\AEGIS NIDS\runtime\aegis-nose.exe' -Algorithm SHA256
```

If all three match the arm-time hashes and `process_generation_ms` is unchanged
from `1796722742859`, the binary set was stable for the whole window and the
window record says `binary_set_stable=true`, `restore.required=false`
(nothing to restore), `restore.verified=true` (hash identity verified). If any
hash differs, the window is VOID for this build source and must be recorded as
such — a different binary set measured it.

The board is only refreshed from what those commands actually say. No
threshold, waiver or verdict is adjusted to make the gate close.
