# STOP-THE-LINE: installed daemon is not the current-source build — 2026-11-29

**RECORD-ID:** `BUILD-RUNTIME-MISMATCH-STOP-C01E809-20261129`
**BUILD SOURCE:** `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce`
**RECORDS HEAD AT READ TIME:** `42ae09cda86e839746f9ae2fd80403e67d301c8a`
**EVIDENCE LEVEL:** E1/E2 read-only host + local build comparison. Not E5, not a soak result.

## What happened

The owner ran the supplied owner-only draft at `2026-11-29T08:47:56`,
`08:51:05` and `08:51:24` (+07:00). Three run directories were created under
`D:\aegis-tmp\owner-soak-c01e809-*`. Each contains `transcript.txt`,
`baseline.json`, `backup\`, `soak.baseline.json` and `soak-initial.json`, but
**no `start.json`** and **no scheduled task exists**: the script correctly
failed closed before arming.

Each `transcript.txt` ends with `INITIAL_EXIT=3`. Each `soak-initial.json`
records:

```
verdict = FAIL
daemon_health_state = DEGRADED
daemon_state = RUNNING
problems = ["daemon reports DEGRADED (state=DEGRADED, runtime_state=RUNNING)"]
all four required services = RUNNING
```

A read-only `aegisctl health` query returned `degraded: true`,
`loss_budget: 0`, `queue_dropped_total: 6171`,
`minifilter_ring_dropped: 16994`, `minifilter_pipeline_dropped: 1784`,
`nose_connected: true`, `workers.failed: false`, all subsystems RUNNING.
`src/control/state_machine.zig:441-447` makes any loss counter above the
budget set `data_loss_observed` and therefore DEGRADED. This is correct
fail-closed behaviour; no budget, gate or verdict was changed.

## STOP-THE-LINE finding

`zig build` at the current source produced a daemon whose SHA-256 differs from
the installed daemon:

| Artifact | SHA-256 | AEGIS-003 additive fields present |
|---|---|---|
| `zig-out\bin\aegis_nids.exe` rebuilt from current source | `F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F` | yes (`last_transition_ms`, `reason`, `recovery_state`, `data_loss_observed`) |
| `C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe` installed | `6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98` | no |

Commands used (read-only apart from the local repo build, which writes only
ignored `zig-out`/cache paths):

```
zig build
(Get-FileHash zig-out\bin\aegis_nids.exe -Algorithm SHA256).Hash
Get-FileHash 'C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe' -Algorithm SHA256
python -c "from pathlib import Path; ... 'recovery_state' in s ..."
git status --short   # empty; no tracked file changed
```

`build_manifest.json` claims `source_commit: c01e809` but its `build_date` is
`2026-11-26T08:47:47Z`, earlier than the c01e809 commit. It does not override
the byte-level comparison above. AGENTS.md STOP-THE-LINE names
**build/runtime mismatch** explicitly; it is not worked around.

## Consequences

1. The draft at `analysis/current-head/owner-run/owner-soak-c01e809.ps1` is
   **WITHDRAWN — DO NOT RUN**. Its pinned daemon hash `6F548AF7…` describes the
   stale installed binary, not the current source build.
2. No soak is armed. `soak_24h` remains OPEN; board remains 5/6 PASS —
   NOT SHIPPABLE.
3. Before any new soak can be considered, the owner must decide how the
   current-source runtime (`F0E8E4E4…`) is to be built, staged and installed,
   and must re-verify nose and PEP provenance too. The agent must not change
   host binaries, services, scheduled tasks or gates.
4. Even after a correct install, the accumulated loss counters must be reset
   by an owner-controlled daemon/minifilter recycle and a fresh preflight
   showing `RUNNING` with zero loss counters. Otherwise the same fail-closed
   DEGRADED verdict is correct and expected.

Nothing in this record closes a gate, creates an E5/E6/E7 claim, or authorizes
a host action.

## Resolution prepared (2026-11-29, repo-side only)

The owner requested a complete runnable package. Repo-side preparation is
recorded in `analysis/current-head/BUILD-ARTIFACTS-C01E809-20261129.md`,
`analysis/current-head/owner-run/RUNBOOK-OWNER-CURRENT-C01E809.md` and
`analysis/current-head/owner-run/owner-soak-current-c01e809.ps1`.

Scope of the prepared fix: install **only** the stale daemon from the
current-source build (`F0E8E4E4…`), verify-but-do-not-replace the already valid
nose (`8C05FE48…`) and PEP (`6E05AAE1…`), recycle `AegisNids` to reset daemon-side
loss counters, require a clean preflight, then arm the SYSTEM finalizer at
exactly `T + 24 h`. No gate, threshold, budget, verdict or soak rule changes.

Executing that script is an owner-only host action. The agent has not installed
anything, recycled any service, registered any task or run any soak. `soak_24h`
remains OPEN and the board remains 5/6 PASS — NOT SHIPPABLE until real 24-hour
artifacts are consumed.
