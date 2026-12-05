# ROOT CAUSE — 24 h soak FAIL at build source `c01e809` (2026-11-30)

**RECORD-ID:** `ROOT-CAUSE-SOAK-FAIL-C01E809-20261130`
**Build source of the failing binary:** `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce`
**Installed daemon (failing):** `C:\Program Files\AEGIS NIDS\runtime\aegis_nids.exe`, SHA-256 `F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F`, pid `24764`
**Soak window:** `2026-11-29T09:28:43+07:00` → `2026-11-30T09:28:47+07:00` (owner-armed, `loss_budget=0`, `shed_budget=0`)
**Evidence level:** live production-host observation + source inspection (E5-observed defect, **not** a qualification PASS). The fix slice below is proven only at E2 (build/unit); it is not installed on the host and no new soak has been armed. No gate, budget, threshold, verdict or waiver was changed.
**Status:** `soak_24h` stays OPEN. Board stays **5/6 PASS — NOT SHIPPABLE**.

---

## 1. Verdict

The soak FAIL is a **real product defect**, reproducible from its own counters, not a host fluke and not a measurement artifact.

> **Root cause:** the daemon writes its own two log files *inside* `C:\Windows\System32\logs\`,
> and rule **R1001 "System32 Write Attempt"** matches every `\Windows\System32` path.
> Every detection therefore writes two System32 files, each write is a new FIM write event,
> each such event is a new R1001 detection, which writes two more System32 files — a closed,
> self-sustaining detection loop. The loop saturated the event fabric
> (`minifilter_ring_dropped`, `queue_dropped_total`, `minifilter_pipeline_dropped`), kept the
> daemon `DEGRADED`, and wrote **66.7 GB** into one unbounded alert file until `C:` reached
> **0 bytes free**.

## 2. Proof chain (each step observed, not assumed)

| # | Fact | Value / source |
|---|---|---|
| 1 | Service working directory is the Windows system directory | daemon diagnostic log, 1,033 startup lines including the soak start at `1795919323`: `startup context: cwd=C:\Windows\System32` |
| 2 | Both log paths are **relative** (failing build) | `src/forensic/alert_log.zig` `ALERT_PATH = "logs/alerts.ndjson"`; `src/forensic/forensic_log.zig` `LOG_FILE_PATH = "logs\\aegis_core.ndjson"` |
| 3 | Resolved location | `C:\Windows\System32\logs\alerts.ndjson` (66,738,761,451 B) and `C:\Windows\System32\logs\aegis_core.ndjson` (+ rotated) |
| 4 | Every detection writes **two** files in that directory | `src/pipeline/event_processor.zig:743-745` (evidence log, detections only) and `:750-752` (alert file, detections only) |
| 5 | R1001 matches any System32 path | `config/Rules.json`: `"regex_pattern": "C:[\\\\/]Windows[\\\\/]System32|\\\\windows\\\\system32"`; FNV-1a("R1001") = **3813986375** |
| 6 | Every sampled alert is R1001 | 400/400 sampled lines across the whole 66.7 GB file have `rule_id = 3813986375` |
| 7 | The matched payload is exactly our own log paths | evidence log, current file, 243,240 records: R1001 with `payload_len = 38` → 234,199 records; `payload_len = 42` → 8,075. `len("C:\Windows\System32\logs\alerts.ndjson") = 38`; `len("C:\Windows\System32\logs\aegis_core.ndjson") = 42`. **99.6 % of all detection records are our own two log files.** |
| 8 | The minifilter drain is dominated by our own alert writes | 107,959 `[MINI] N kernel events drained` lines; **87,753 (81.3 %)** name `...\Windows\System32\Logs\alerts.ndjson` as the last drained event, written by the daemon pid (`24764` during the soak) |
| 9 | The loop ran the whole soak window | `detections = 61,397,853`; `alert_file.written = 61,322,941`; `alert_file.failed = 78,420`; `events_processed = 135,602,779` ≈ 2.2 × detections — i.e. the workload **is** the two writes per detection |
| 10 | Alert file lifetime | first line `2026-11-26 16:21:30`, ~202 M lines, ~588 lines/s average over 3.98 days; ~19 GB added inside this 24 h window |
| 11 | Loss counters == soak verdict | `queue_dropped_total = 2,858,747`, `minifilter_ring_dropped = 48,799,572`, `minifilter_pipeline_dropped = 692,386`, identical in `result.json` and in live `health` |
| 12 | Disk full | `C:` free bytes `0` of `287,446,134,784`; alert appends now fail (`failed = 78,420`) |

## 3. Why the built-in mitigations did not stop it

| Mitigation | Why it does not apply |
|---|---|
| Storm shed (Write/NameDelete ≥ 75 % queue depth) | System32 paths are **deliberately exempt** — `shouldAdmitEtwWrite()` returns true for `\windows\system32\` (`src/pipeline/telemetry_threads.zig:185-196`) and the shed exemption ring only runs inside the shed branch. A self-write into System32 is therefore never the shed row. `shed_overload = 0` confirms nothing was shed. |
| Critical slots / per-source isolation | FIM events under `c:\windows\system32\` are **privileged** (`src/pipeline/event_queue.zig:54-93`): the loop traffic gets the reserved tail and is exempt from the per-source share, so it displaces real telemetry instead of being throttled. |
| FIM duplicate probe / dedup | Dedup suppresses repeats of the *same* path/ts; the loop is self-renewing (new appends, new timestamps, new `trace_id` each pass), so dedup cannot drain it. |
| ETW write filter | Explicitly keeps System32 writes for R1001/R1004. |
| Health `DEGRADED` | Correctly reported (`reason: data_loss_observed`), but it only labels the loss; it does not stop the loop. |

There was **no self-exclusion** anywhere in the FIM/pipeline path for the daemon's own log
files or process in the failing build. The loop is therefore structural, not a race.

## 4. Secondary factors (real, but not the primary cause)

1. **Unbounded alert file (failing build).** `alert_log.zig` appended to one fixed path with no rotation and no size cap. The evidence log rotates at 100 MB × 7 (`forensic_log.zig:32-33`); the alert file never rotated. One file grew to 66.7 GB and filled the volume.
2. **Log location inherited from service cwd.** Relative `logs/...` under a service means `%SystemRoot%\System32`. Even without the loop, this puts AEGIS's own rotating evidence log inside the most sensitive directory on the host and inside its own R1001 scope.
3. **R1001 breadth (already known).** Evidence index records the same finding: *"R1001 is broad and fires on legitimate System32 writes; not addressed here"* (`EVIDENCE_INDEX.json`). The self-write turns that known false-positive class into a positive-feedback loop.
4. **Registry rule 2 traffic** (`registry change matched rule 2: HKLM\SYSTEM\CurrentControlSet\Services`, 243,949 lines over 13 days ≈ 0.2/s) is real but ~3 orders of magnitude smaller than the R1001 loop; it is a contributor of alert volume, not the driver of the drops.

## 5. Ruled out (so the next attempt does not chase them)

| Candidate | Evidence against |
|---|---|
| Nose / capture loss | `nose_frames_rejected = 0`, `nose_frames_dropped = 0`, all framing/identity/capacity counters `0`, `nose_pipe_errors = 0` |
| Daemon restart / instability | `process_generation_ms = 1795919323513` unchanged over the whole window; `scm_restarts = []`; uptime 24 h |
| Restore/drift | `restore.verified = true`, `drift = []`, installed hashes match `start.json` |
| Services down | all four services `RUNNING` |
| Budget/verdict manipulation | `loss_budget = 0`, `shed_budget = 0` throughout; no waiver applied |
| "Just a busy host" | 99.6 % of detection records are the daemon's own log filenames; ambient churn cannot explain `payload_len` 38/42 dominance |

## 6. Owner decision and landed fix (2026-11-30)

Owner chose **A + B + C** and specifically **hard-coded `D:\AEGIS\logs`** over
`%ProgramData%\AEGIS\logs`. Accepted limitation: a host without a `D:` volume cannot run
this build's log writers; they fail loudly (`log_dir_unavailable`, `alert_file.failed`) and
never silently fall back to a rule-matching path.

| Part | Landed change |
|---|---|
| A — relocate | New single source of truth `src/core/log_paths.zig`: `LOG_DIR = D:\AEGIS\logs`, `ALERT_PATH`, `EVIDENCE_PATH`; `src/forensic/alert_log.zig` and `src/forensic/forensic_log.zig` use absolute paths, create the directory and probe failure honestly. Payload captures, SIEM file destination/spool and `control.logsTail` follow the same directory. Readers updated: `tools/aegisctl.py`, `tools/aegisctl/config.py` (dev fallback), `tools/aegisctl/graph.py`, `tools/aegisctl/web_dashboard/app.py`, `tools/lab_attack_window.py`. |
| B — self-exclusion | `src/capture/minifilter_reader.zig::submitRecord` consumes writes inside the producer-owned log dir and increments new counter `runtime_state.g_fim_self_filtered`; exposed in `queue.stats`. The legacy System32 location is **not** exempt — a real write there still detects. No rule, threshold or verdict was relaxed. |
| C — bound | `alerts.ndjson` rotates at 100 MB × 7 (`ALERT_MAX_FILE_SIZE`, `ALERT_MAX_FILES`) like the evidence log; `metrics.snapshot` reports the real (JSON-escaped) fixed path. |

Note: `metrics.snapshot` previously spliced a raw path into hand-built JSON; the absolute
Windows path's backslashes broke parsing. `log_paths.ALERT_PATH_JSON` now supplies the
escaped form, pinned by a unit test and by the metrics parse test.

## 7. Regression tests (red before, green after)

1. `src/core/log_paths.zig`: production paths are absolute, contain no `\windows\system32`, and the FIM self-filter matches drive/device/rotated forms but **not** the legacy System32 path or lookalike dirs.
2. `src/forensic/alert_log.zig`: `appendToWithLimit` rotates at the cap and keeps bounded generations (no unbounded file).
3. `src/control/handler_registry.zig`: `metrics.snapshot` parses and reports the real fixed path; `queue.stats` carries `fim_self_filtered`.
4. `tests/tools/test_web_dashboard.py` and `tests/tools/test_lab_attack_window.py`: reader path pins updated.

## 8. Real verification of the fix slice (E2 only)

- `zig build` → `EXIT=0`.
- `zig build test --summary all` → `8/8 steps succeeded; 2164/2174 tests passed; 10 skipped`, `test success`.
- `python -m pytest tests/tools tests/security tests/forensics tests/runtime -q` → `1104 passed, 1 skipped, 27 subtests passed`.
- The installed host binary is still `F0E8E4E4…` (failing build); the new build has **not** been installed. No E3/E4/E5/E6/E7 claim is made for the fix.

## 9. Reclaim, consequence and blockers

- Owner ran `D:\aegis-tmp\owner-reclaim-alerts-20261130.ps1` dry-run then `-Apply` at 16:30:
  tail signature 48/50 R1001, `C:` free `0` → `66,719,080,448` (+62.14 GB), service left **Stopped** on purpose.
  Head/tail 2 MB slices + manifest: `D:\aegis-tmp\soak-evidence\alerts-reclaim-20261130-163029.json`
  (`head_sha256 43A75DA4…`, `tail_sha256 26A1C44B…`, full hash not computed).
- The FAIL is **not** VOID: full 24 h, stable process generation, verified restore.
- Re-arming a soak with the currently installed binary would fail the same way. Owner must
  install the new build first, then arm a fresh window; until then `soak_24h` stays OPEN and
  the board stays **5/6 PASS — NOT SHIPPABLE**.
- No E7 / release / driver-signing / HLK / catalog / Authenticode claim is made or implied.

## 10. Reproduction key (read-only, failing build)

```
C:\Windows\System32\logs\alerts.ndjson             66,738,761,451 B, 400/400 sampled lines rule 3813986375
C:\Windows\System32\logs\aegis_core.ndjson         99.6 % of records: R1001, payload_len 38 / 42
C:\Program Files\AEGIS NIDS\logs\aegis-daemon-diagnostic.log
    1,033 x "startup context: cwd=C:\Windows\System32"
    87,753 / 107,959 "[MINI] ... last: FILE ...\Windows\System32\Logs\alerts.ndjson"
health: detections 61,397,853 | alert_file.written 61,322,941 | failed 78,420
        queue_dropped_total 2,858,747 | minifilter_ring_dropped 48,799,572 |
        minifilter_pipeline_dropped 692,386 | process_generation_ms 1795919323513
```
