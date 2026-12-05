# Owner runbook — current-source soak at `c01e809` — 2026-11-29

**STATUS:** OWNER-RUN PACKAGE — the agent prepared only repo files. The agent did
not copy anything to the host, did not install a binary, did not recycle a
service, did not register a task and did not run the soak. Build source
`c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce`.

## Why this package exists

The earlier attempt failed closed correctly. Read-only checks proved:

| Component | Installed SHA-256 | State |
|---|---|---|
| `aegis_nids.exe` | `6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98` | **STALE** — no AEGIS-003 health fields; caused `DEGRADED` |
| `aegis-nose.exe` | `8C05FE485D2548DF50C83F5BEA792F4228FEAE387306668A439912A39A7D24D4` | valid, current-source — verified, NOT replaced |
| `aegis_pep.dll` | `6E05AAE1BAE000C8D2C1A841EFF9B65035E5131066FFB43800AD414659564926` | valid, current-source — verified, NOT replaced |

`zig build` from current source produces daemon
`F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F`, which
contains the AEGIS-003 fields (`last_transition_ms`, `reason`,
`recovery_state`, `data_loss_observed`). See
`analysis/current-head/BUILD-ARTIFACTS-C01E809-20261129.md` and
`analysis/current-head/BUILD-RUNTIME-MISMATCH-STOP-C01E809-20261129.md`.

## ONE command (elevated PowerShell)

```powershell
Copy-Item 'C:\Users\User\.local\share\opencode\worktree\a6f58a\rule-coverage-20261119\analysis\current-head\owner-run\owner-soak-current-c01e809.ps1' 'D:\aegis-tmp\owner-soak-current-c01e809.ps1' -Force; powershell -NoProfile -ExecutionPolicy Bypass -File 'D:\aegis-tmp\owner-soak-current-c01e809.ps1' -Mode start
```

Running this is the owner authorizing these host steps (the script performs
them; the agent does not):

1. Verify the repo daemon is the current-source build; verify installed nose
   and PEP are the validated hashes.
2. Fail closed if `AEGIS_LOSS_BUDGET` exists, `AEGIS_NOSE_IFACE` is not
   `\Device\NPF_Loopback`, or any of the four services is not Running.
3. Write `baseline.json` and back up the three installed files to `backup\`.
4. Stop **both** `AegisNids` and `AegisMinifilter`. Windows locks a running
   `.exe`, and `minifilter_ring_dropped` is a kernel-side cumulative counter
   polled from the driver (`src/capture/minifilter_reader.zig:278`) — only a
   driver reload resets it.
5. Install **only** `aegis_nids.exe` if it is not already the pinned build;
   verify the hash. Then start `AegisMinifilter` first and `AegisNids` second.
   On any failure the original binary is restored from `backup\` and both
   services are restarted.
6. Wait until health is `RUNNING`, `degraded=false`, and every loss counter is
   `0`. Fail closed otherwise — **no task is armed**.
7. Set `T` only after clean health, run the initial gate with no budget flags,
   then register a SYSTEM task that calls the **same file** with
   `-Mode finalize` at exactly `T + 24 h`. Verify `NextRunTime` to the second;
   disarm and throw on mismatch.

Nothing is swapped inside the window. `soak_24h` is still OPEN until real
24-hour artifacts exist.

## Lines to expect

```
SOURCE_DAEMON_PINNED_c01e809... hash=F0E8E4E4...
INSTALLED_NOSE_PEP_VERIFIED_UNCHANGED
INSTALLED_CURRENT_SOURCE_DAEMON hash=F0E8E4E4...
DAEMON_RECYCLED services_all_running
HEALTH_CLEAN_AFTER_RECYCLE degraded=false loss_counters=0
SOAK_START=yyyy-MM-ddTHH:mm:ss BUILD_SOURCE=c01e809...
PREFLIGHT_CLEAN verdict=IN_PROGRESS health=RUNNING all_loss_counters=0
FINALIZER_TASK=AegisNidsSoakFinalizeCurrentC01E809_<stamp> NEXT_RUN=<T+24h>
OWNER_SOAK_START_DONE run_dir=D:\aegis-tmp\owner-soak-current-c01e809-<stamp>
```

Any `throw` is fail-closed: no task is armed, and the pre-install files remain
in `<run_dir>\backup`. Send the error and the transcript to the agent.

## What to send back after arming

`task name` · `D:\aegis-tmp\owner-soak-current-c01e809.ps1` · `T` (from the
`SOAK_START=` line) · `run_dir`. The agent then read-only verifies: task
`Ready`, `Execute`/`Arguments` point at that real file, `NextRunTime ==
T + 24 h` to the second, installed hashes match `start.json`,
`AEGIS_NOSE_IFACE=\Device\NPF_Loopback`, no `AEGIS_LOSS_BUDGET`, four services
`Running`, and `soak-initial.json` clean. Only then is waiting honest.

At `T + 24 h` the SYSTEM task runs `-Mode finalize`, which writes `result.json`
with `verdict`, `elapsed_hours`, `restore.verified` and `finalize.log`. The
agent consumes only those real artifacts. PASS is never pre-declared.

## Observed failure at 09:18 and the correction

Three attempts at `09:18:32`, `09:18:39` and `09:18:57` created run directories
but stopped immediately after `PRE_INSTALL_BACKUP_WRITTEN`. No task was armed
and the installed daemon is still the stale `6F548AF7…` (read-only hash check).
Cause: the script copied over `aegis_nids.exe` while `AegisNids` was Running;
Windows holds a lock on the executing image. The script now stops the service
before the copy, starts it afterwards, and rolls back to the backup on any
failure. No gate, threshold or verdict was changed to accommodate this.

### 09:21 run — install succeeded, preflight still DEGRADED

The run at `09:21:26` completed the install: installed daemon is now
`F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F` and all
four services are Running. It still armed no task because health stayed
`DEGRADED` with `reason=data_loss_observed` and
`minifilter_ring_dropped=100723` while every other loss counter was `0`.

Read-only sampling across 12 s showed that value **frozen**, and source
`src/capture/minifilter_reader.zig:271-278` proves it is copied from the
kernel driver's `GET_STATS` `DroppedEvents` — a cumulative, driver-lifetime
counter. Recycling only the daemon cannot clear it. The script now recycles
`AegisMinifilter` too before `T`, reloads it first, and logs the last bad
state into `transcript.txt` for diagnosis. No budget, gate or verdict changed.

### 09:24 / 09:47 runs — services recycled, health probe crashed

Both runs reached `SERVICES_ALL_RUNNING_AFTER_RECYCLE` and then died with a
PowerShell `NativeCommandError` wrapping a Python traceback. Root cause was in
the script, not the host: the health helper received the repo root as
`sys.argv[1]` instead of `<repo>\tools`, so `from aegisctl.client import
AegisClient` raised `ModuleNotFoundError: No module named 'aegisctl'`. Because
`$ErrorActionPreference='Stop'`, merged native stderr became a terminating
error before the script could read the exit code.

Fixed: the helper now receives `Join-Path $Repo 'tools'`, and every native
Python invocation temporarily switches to `ErrorActionPreference='Continue'`,
captures output and checks `$LASTEXITCODE` explicitly. A direct re-run of the
unchanged helper with the corrected path now returns
`state=RUNNING degraded=false ring=0 pipe=0 queue=0` (read-only check after the
09:47 recycle). No gate, threshold or verdict changed.

## Residual risk (stated honestly)

- Recycling `AegisNids` briefly stops the IDS daemon. If it fails to restart,
  the script throws with the backup location; the owner must decide the next
  host action. The agent cannot repair the host.
- If minifilter counters are kernel-side rather than daemon-side, preflight may
  still show nonzero counters after the daemon recycle. That is a correct
  fail-closed result, not something to waive.
- Fresh `go build` / `cargo build` in this session produced different bytes
  from the installed nose/PEP (toolchain drift). Those fresh builds were
  deliberately **not** installed, to avoid changing already-validated
  components.
