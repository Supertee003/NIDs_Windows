# Owner-run 24 h soak draft for build source `c01e809` — 2026-11-29

> **WITHDRAWN — DO NOT RUN — STOP-THE-LINE (2026-11-29).** The installed daemon
> is not the current-source build: `zig build` at `c01e809` produces
> `F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F`, while
> the installed daemon is
> `6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98` and lacks
> the AEGIS-003 health fields. The owner's three attempts at
> `08:47:56` / `08:51:05` / `08:51:24` all failed closed at preflight
> (`DEGRADED` from accumulated loss counters with `loss_budget=0`); no task was
> armed and no binary changed. See
> `analysis/current-head/BUILD-RUNTIME-MISMATCH-STOP-C01E809-20261129.md`.
> Everything below is kept verbatim as the withdrawn draft, not as guidance to
> run.

**STATUS:** OWNER-RUN TEMPLATE — not executed, not armed, and not written to the
host by the agent. Build source `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce`.
This file is a records-only draft; it changes no gate, threshold, workflow or
verdict. `soak_24h` remains OPEN until real artifacts are consumed.

## Why no runtime swap is needed

Read-only host check at `2026-11-29T08:32+07:00` proved the installed runtime
already is the `c01e809` candidate:

| File | Installed SHA-256 |
|---|---|
| `C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe` | `6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98` |
| `C:\Program Files\AEGIS NIDS\runtime\aegis-nose.exe` | `8C05FE485D2548DF50C83F5BEA792F4228FEAE387306668A439912A39A7D24D4` |
| `C:\Program Files\AEGIS NIDS\runtime\aegis_pep.dll` | `6E05AAE1BAE000C8D2C1A841EFF9B65035E5131066FFB43800AD414659564926` |

The script therefore only snapshots and backs up installed files; it never
swaps binaries mid-window (that was the VOID cause in the earlier run). It
fails closed if any hash, the `AEGIS_NOSE_IFACE` machine variable, the absence
of `AEGIS_LOSS_BUDGET`, or any of the four required services does not match.

## Only command the owner needs

From an **elevated** PowerShell, paste one line:

```powershell
Copy-Item 'C:\Users\User\.local\share\opencode\worktree\a6f58a\rule-coverage-20261119\analysis\current-head\owner-run\owner-soak-c01e809.ps1' 'D:\aegis-tmp\owner-soak-c01e809.ps1' -Force; powershell -NoProfile -ExecutionPolicy Bypass -File 'D:\aegis-tmp\owner-soak-c01e809.ps1' -Mode start
```

Do **not** reuse `D:\aegis-tmp\owner_soak_start.ps1`,
`D:\aegis-tmp\owner_soak_finalize.ps1` or
`analysis/current-head/soak-466a226.ps1`: they pin `aa3b7b0` and `3500` and
would VOID the run.

## Expected lines in `transcript.txt`

```
INSTALLED_RUNTIME_PINNED_c01e809... swap=NONE
SOAK_START=yyyy-MM-ddTHH:mm:ss BUILD_SOURCE=c01e809...
PREFLIGHT_CLEAN verdict=IN_PROGRESS health=RUNNING all_loss_counters=0
FINALIZER_TASK=AegisNidsSoakFinalizeC01E809_<stamp> NEXT_RUN=<T+24h>
OWNER_SOAK_START_DONE run_dir=D:\aegis-tmp\owner-soak-c01e809-<stamp>
```

Any `throw` is fail-closed: no task is armed (or a mismatched task is
disarmed), and no installed binary is changed. Send the error to the agent.

## What the owner sends back after arming

`task name` · `D:\aegis-tmp\owner-soak-c01e809.ps1` · `T` (the `SOAK_START=`
value). The agent then read-only verifies: task `Ready`, `Execute`/`Arguments`
point at that real script path, `Get-ScheduledTaskInfo.NextRunTime` equals
`T + 24 h` to the second, hashes match the table above, no
`AEGIS_LOSS_BUDGET`, `AEGIS_NOSE_IFACE=\Device\NPF_Loopback`, four services
`Running`, and `soak-initial.json` clean. Only then is waiting honest.

At `T + 24 h` the SYSTEM task calls the same file with `-Mode finalize`,
which runs `tools/host_soak_check.py --start T --hours 24 --baseline <run>\soak.baseline.json --json <run>\result.json`
(no `--loss-budget`, no `--shed-budget`), restores from `<run>\backup`,
verifies `restore.verified`, and writes `<run>\finalize.log`. The agent
consumes only those real artifacts; PASS is never pre-declared.
