# `c01e809` soak attempt `20261128-051541` — VOID: no SYSTEM finalizer, no 24 h verdict, no restore

**RECORD-ID:** `SOAK-VOID-NO-FINALIZER-C01E809-20261128`  
**BUILD SOURCE:** `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce` (unchanged; records-only)  
**RUN-ID:** `20261128-051541`  
**SOAK START:** `2026-11-28T05:24:00` (local clock)  
**TARGET END:** `2026-11-29T05:24:00` (local clock)  
**OBSERVED AT:** `2026-11-29T08:00:09+07:00` (read-only inspection)  
**RELATED:** `docs/PATH-TO-COMPLETE.md`, `docs/OWNER-ACTIONS.md`, issue #54 acceptance rule

This is a **records-only VOID report**. It does not rewrite earlier soak records, does not close a gate, and does not create a PASS, E5/E6/E7, signature or driver-load claim.

## What was actually observed

1. Before preflight the owner swapped the installed runtime to the pinned current-source set. Read-only hashing at `2026-11-29T08:00` found all three installed files still equal to the `c01e809` pins:

   | File | Installed SHA-256 |
   |---|---|
   | `aegis_nids.exe` | `6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98` |
   | `aegis-nose.exe` | `8C05FE485D2548DF50C83F5BEA792F4228FEAE387306668A439912A39A7D24D4` |
   | `aegis_pep.dll` | `6E05AAE1BAE000C8D2C1A841EFF9B65035E5131066FFB43800AD414659564926` |

   No restore of pre-soak binaries occurred, so there is no `restore.verified=true` artifact.

2. `soak.baseline.json` and `soak-initial.json` were written at the pinned start `2026-11-28T05:24:00` with `verdict=IN_PROGRESS`, `daemon_health_state=RUNNING`, `problems=[]`, `loss_budget=0`, `shed_budget=0`, `minifilter_ring_dropped=0`, `scm_restarts=[]` and all counter deltas `0`. This is a valid clean **preflight**, not a completed window.

3. A later snapshot was written to `soak-final.json` at `2026-11-28T05:30:10` — only **0.1 h** after the start. Its own content is `verdict=IN_PROGRESS`, `elapsed_hours=0.1`, `problems=[]`. Despite the filename it is **not** a 24 h final check and must not be read as one.

4. At `2026-11-29T08:00:09`, after the target end had passed, the run directory `D:\aegis-tmp\owner-soak-c01e809-20261128-051541` contained only `soak.baseline.json`, `soak-initial.json`, `soak-final.json` (the 0.1 h snapshot) and `nose.stderr.txt` (0 bytes). There was **no** `result.json`, `finalize.log`, `start.json`, `baseline.json` or `transcript.txt`.

5. Read-only host inspection found no finalizer mechanism:
   - `Get-ScheduledTask` and `schtasks /query /v` list no task whose name or action contains `soak`, `finalize`, `c01e809` or `host_soak_check`; the only AEGIS task is `AegisBootSequence` (last run `2026-11-26`).
   - `C:\Windows\System32\Tasks` has no task XML modified since `2026-11-28`.
   - No `PSScheduledJob`, no soak-related Windows service, and no TaskScheduler Operational events (that log is disabled on this host).
   - The hidden PowerShell PID `5428` created at `2026-11-28T05:04:14` is the parent of `aegis-nose.exe` (PID `22520`, created `05:18:32`) — it is the nose launcher, not a finalizer.
   - A read-only sweep of `D:\`, `C:\Program Files\AEGIS NIDS`, `C:\ProgramData` and `C:\Users\User` found no `result.json`, `finalize.log`, `soak-final` or transcript file modified after `2026-11-29T00:00`.

## Consequences (no extrapolation)

- The wall clock passed, but the window has **no final check, no verdict and no verified restore**. It is **VOID** as soak evidence.
- `soak_24h` stays **OPEN**; the board remains **5/6 PASS — NOT SHIPPABLE**.
- No gate, threshold, budget, waiver, verdict or test was edited; nothing was pre-declared PASS.
- No PASS, E5, E6, E7, new signature, signed driver, catalog, Authenticode, HLK or driver-load claim arises from this record.
- The published release identity `v1.1` / `466a226` / `a53eda8` and anchor `DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=` are unchanged.

## Verbatim artifacts and integrity

`analysis/current-head/raw-c01e809-20261128-051541/`

| File | SHA-256 | Bytes | Source equality |
|---|---|---|---|
| `soak.baseline.json` | `0C053C438F4E981E890B2563E33FC75F315346A9C0D46ABA8BC671F7D40FCE7B` | 599 | byte-exact copy, SHA-256 match |
| `soak-initial.json` | `62637201A943FA101CA363AB88464538D534D79BE2DC7045A7D372284D0FA4EA` | 2177 | byte-exact copy, SHA-256 match |
| `soak-final.json` | `E8048E5D8B634BA7096B49E2DFDD34ECA36467E2BA61E8B7965BFB3A0C5E3093` | 2170 | byte-exact copy, SHA-256 match; content is the 0.1 h snapshot |

`nose.stderr.txt` is 0 bytes at the source and was held open by the live `aegis-nose.exe` process, so it was not copied and no hash equality is claimed for it. Missing artifacts are recorded as absent rather than reconstructed. Clock labels follow the operator's `+07:00` filesystem clock; no UTC conversion is claimed.

## Required before any further host window

1. Arm exactly **one** SYSTEM scheduled finalizer with a real script path (no placeholder), then confirm with `Get-ScheduledTask` that the task exists **before** starting the clock.
2. Reset the baseline at the new start and run the final check with the explicit start string, `--hours 24` and the saved baseline; do not add `--loss-budget` or `--shed-budget`.
3. The finalizer must restore from its own backup and write `result.json` with a real `restore.verified` value, plus `finalize.log` and transcript, at their real paths.
4. Until those artifacts exist, consume nothing as PASS and do not touch the host from the agent side.
