# SOAK2-CLOSEOUT-20261116 - failed 24 h result and derived 12 h assessment

> **DRAFT - 24 H RAW GATE FAIL; DERIVED 12 H RESULT PASS; RELEASE AUDIT BLOCKED.**
> The values below preserve the authoritative 24 h failure. A distinct derived
> record evaluates the post-reboot interval under the later 12 h policy; it does
> not change the 24 h verdict or close the other release gates.

**Created:** 2026-11-16T00:41+07:00
**Window:** `2026-11-15T16:50:31` -> `2026-11-16T16:50:31` (24 h)
**Build under test:** `aegis_nids.exe` sha256
`7955a6e3c9bb8ac4e5872114b33316aada74f09e39f48c0513ba6ffa58d71a18`,
build source `7c604d5` (verified by hash, not filename)
**Window record:** `analysis/current-head/SOAK2-20261115.md`
**Baseline:** `admin-evidence/e5-clean-host-20261115-soak2/soak-24h.baseline.json`

## 1. Gate command and verdict

```powershell
python tools/host_soak_check.py `
  --start 2026-11-15T16:50:31 `
  --baseline admin-evidence\e5-clean-host-20261115-soak2\soak-24h.baseline.json `
  --hours 24 --loss-budget 3500 --shed-budget 20000 `
  --json admin-evidence\e5-clean-host-20261115-soak2\soak-24h-delta-latest.json
```

| Fact | Value |
|---|---|
| Verdict | `FAIL` |
| Elapsed | `24.95` h |
| Daemon uptime | `16.03` h |
| `problems` | `["daemon uptime 16.03h is shorter than the soak 24.95h (process restarted mid-soak)"]` |
| SCM restarts (7031/7034) | `[]` |
| Services | All four (`AegisNids`, `AegisAggregator`, `AegisWfp`, `AegisMinifilter`) `RUNNING` |
| Loss counters | All reported loss counters `0` (loss budget `3500`) |
| `shed_overload` | `656` (shed budget `20000`) |
| Gate artifact | `admin-evidence/e5-clean-host-20261115-soak2/soak-24h-delta-latest.json` |

`PASS` requires: both required services RUNNING, daemon reachable with uptime at
least the window, `state` not DEGRADED, every loss counter within 3,500, policy
shed within 20,000, and no SCM restart inside the window. The elapsed duration
met the required hours, but daemon uptime did not; the raw gate remains `FAIL`.
The observed counters after the restart do not prove counter continuity across
the whole window.

## 2. Counter ledger

Baseline at `2026-11-15T16:50:31` (tool-captured): every loss counter 0,
`shed_overload` 0, loss budget 3,500, shed budget 20,000.

| Counter | At 23:09 (6.32 h) | Live at 00:42 (7.85 h) | At gate |
|---|---:|---:|---:|
| `queue_dropped_total` | 1,387 | 1,387 | 0 |
| `source_quota_shed` | 1,387 | 1,387 | Not reported |
| `shed_overload` | 0 | 1,094 | 656 |
| `reserved_tail_shed` | - | 0 | Not reported |
| `depth_peak` | - | 7,168 | Not reported |
| nose rejected/dropped/pipe errors | 0/0/0 | 0/0/0 | 0/0/0 |
| minifilter ring/pipeline dropped | 0/0 | 0/0 | 0/0 |

Intermediate sources are recorded so the gate verdict cannot be rewritten from
memory: the 23:09 sample is `admin-evidence/.../soak-24h-delta-latest.json`
(`IN_PROGRESS`), the 00:42 sample is `aegisctl.py queue --json`.

“Not reported” means the raw gate artifact has no field for that counter; no
value is inferred. The daemon restarted during the window, so final counter
deltas are not evidence of uninterrupted counter history.

The 1,387 dropped rows are all `capture_etw` / kind `reg_change`, counted as
`source_quota_shed` - the bounded ETW source share rejected them before the
pipeline. They are not network rows and they are not overload shed.

## 3. What did not go as predicted

The window record stated two predictions that measurement falsified. Both are
recorded here because a closeout that only lists wins is not a closeout.

1. **"`dropped` stays at 0."** Actual: 1,387 ETW `reg_change` rows were
   quota-shed. They were already present in the 23:09 local gate sample
   (6.32 h), so they predate every operator stimulus; the L4 before-snapshot at
   00:07 local also read 1,387. The build did what the quota is designed to do;
   the prediction was wrong, not the code.
2. **"Nothing in this session will run live gates before 16:50."** Actual: the
   40-port proof and its 10-port control ran at `2026-11-16T00:07`/`00:10`
   local (`2026-11-15T17:07Z`/`17:10Z` in the log and artifact names), i.e.
   7.3 h into the window. The measured cost was 0 dropped, 0 overload shed,
   0 quota growth, so the window survived - but the deviation is disclosed,
   not hidden.
3. **Overload shed was not zero after all.** The 23:09 gate sample read 0; by
   00:42 `shed_overload` was 1,094 and `depth_peak` had reached the 7,168 ETW
   occupancy cap. By construction (`telemetry_threads.zig:359-371`) this shed
   only covers ETW Kernel-File Write / NameDelete rows under storm pressure, so
   no network frame was discarded and no detection row was lost. It is inside
   the 20,000 owner-approved budget; the trigger window (23:09-00:42) has not
   been root-caused beyond "ETW share pressure".

## 4. Deviation record - the L4 proof inside the no-gate window

`DETECT-L4-001` needed a real `>= 20` distinct-port SYN burst from one source.
It was run against the same Wi-Fi link the canonical Go Nose watches:

- positive: 40 SYNs to `192.0.2.1:1-40` in 2.30 s, +26,727 captured frames,
  exactly one R9006 row (`rule 1745456278`, `2026-11-15T17:07:45.820Z` UTC);
- negative control: 10 SYNs in 0.58 s, R9006 = 0;
- cost: `dropped` +0, `shed_overload` +0, `source_quota_shed` +0.

Artifacts and the full argument are in
`analysis/current-head/DETECT-L4-001-20261116.md` and
`admin-evidence/lab-l4-testnet-20261116/`,
`admin-evidence/lab-l4-testnet-negative-20261116/`. The owner decision was to
keep the original window and disclose the deviation rather than restart it;
that decision is recorded in `GAP-TRIAGE-20261116.md` §6.

## 5. Adjacent findings carried out of this window

- `RULE-LAYER-SCOPE-001`: the AC at `event_processor.zig:280` applies
  `KERNEL_PROCESS`-layer rules to wire bytes, so R2003 matches TLS records
  (366 rows, 291 with `src_port 443`). All rows are `observed`; no host effect.
  P3/v1.1 because the fix is a `src/` change that would reopen a soak.
- `DETECT-L4-001` is closed at E5 for one rule, one interface, one stimulus
  class. It is not a remote-attacker or L7 claim.
- Protocol-anomaly IDs (`10000 + kind`) are observe-only evidence and absent
  from `Rules.json`; the runbook now documents how to exercise and read them
  (`docs/runbooks/RB-022-wifi-bridged-lab.md`).
- `tests/integration/test_e6_attack_burst.py` is not sound as written: its
  150-port scan targets `127.0.0.1`, which Npcap does not capture
  (`CAPTURE-LOOPBACK-001`), so its `forensic_records` / `packets_captured` /
  `anomalies` deltas can be satisfied by ambient host traffic. The 2026-11-14
  note in that file already recorded +52 ambient anomalies. Decision is
  post-soak: attribute through a captured path like the L4 sibling, or xfail the
  scored assertion against `CAPTURE-LOOPBACK-001`. The host-effect test in the
  same file stays valid as an invariant; it is not a detection proof.

## 6. Retrospective 12 h assessment and authority

The original 24 h artifact remains `FAIL` and its one-time waiver remains
retired. At the owner's direction, a distinct derived record evaluates a
post-reboot 16.03 h daemon run against the 12 h gate:
`admin-evidence/e5-clean-host-20261115-soak2/soak-12h-derived-post-reboot.json`.
It cites the exact 24 h raw artifact and SHA-256, records the source-defined
zero counter initialization, and uses absolute endpoint counters as
conservative bounds; it does not rewrite the raw failure or claim exact
12 h counter deltas.

The separate baseline attempt started at `22:43:50+07:00` and remains
`IN_PROGRESS` in its unchanged artifact. The owner selected the earlier
measurement instead; the derived evaluation is the later gate assessment and
supersedes that attempt for `soak_12h`. No new soak or machine setting change
was made. A read-only System event query for SCM IDs 7031/7034/7036 in the
derived 12 h interval returned no matching records.

1. **Verify the derived source.** The release audit checks the derived record's
   SHA-256 reference against the unchanged raw JSON and sorts this assessment
   by its `evaluation_at`; ordinary soak records continue to sort by
   `checked_at`.
2. **Read the release board.** `python tools/final_audit.py --release-check`
   was rerun after the offline WDK builds. Both documented scripts succeeded:
   `wdk_build_production.ps1` produced
   `build/x64/wfp/aegis_wfp.sys` (SHA-256
   `2ECE7D52DEBFD45DC15FF381B659CE7391C4A4DF89B65746D8F4B5103988C71C`),
   and `wdk_build_minifilter.ps1` produced
   `build/x64/minifilter/aegis_minifilter.sys` (SHA-256
   `2D9016F2CAB4DD340E705B5D8D6F0609A644299B7872B95F750DD8864F76C497`).
   The WFP build emitted two `ExAllocatePoolWithTag` deprecation warnings.
   No driver signing, installation, or loading was performed. The generated
   T20 JSON is authoritative for the six-gate rollup; its Markdown is the
   rendered summary. It reports `component_audit` and `soak_12h` PASS, and
   exits 1 with two gates open.
3. **Resolve remaining gates.** `release_signature` is open because the
   signature digest prefix `9F87BF36D28149F5...` differs from the current
   `SHA256SUMS` prefix `668C26B10FA24BBC...`. The owner must authorize the
   release-tree/digest decision, then sign the exact current sums with the
   authorized release key and update its signature record. `clean_host_e5`
   remains open because there is no post-install preflight artifact; it needs a
   clean/restored Windows installation, reboot, and PASS preflight with the
   boot-task loader under `C:\Program Files\AEGIS NIDS`. The WDK builds do not
   substitute for this host proof.
4. **Preserve authority and scope.** Keep both raw soak artifacts unchanged.
   No digest refresh, commit, push, merge, or tag is authorized by this
   assessment.

## 7. Limits

1. Historical scope of the original 24 h window: one host, one build. It says
   nothing about a second host or a different workload; the active release
   soak requirement is 12 h.
2. The window has no *authorized* gate activity except the disclosed L4 proof.
   It does not prove detection under sustained load; that is the E4/E6 battery,
   run after the window on the frozen artifact.
3. The 20,000 shed budget remains an owner-level policy decision, not a claim
   that 20,000 discarded rows are free. The observed 1,094 are ETW-only.

## 8. One-time owner waiver for the failed artifact

At `2026-11-16T21:52:43+07:00`, the repository owner authorized a one-time
exception for the exact failed artifact listed in §1. This supersedes the
earlier policy statement in `SOAK-SHED-001` that a waiver could not apply after
a failed measurement, solely to permit a release review with short checks as
supporting evidence. Its entry in `docs/gates/waivers.json` was set to expire
at `2026-11-16T23:59:59+07:00`; it was subsequently removed when the owner
chose the prospective 12 h policy. There is no active waiver for `soak_12h`.

The exception did **not** make this a 24 h PASS: the raw artifact remains
`FAIL`, with 24.95 h elapsed and only 16.03 h daemon uptime. The reboot cause
remains unknown; the 24 h claim is historical and is not the active gate.
The prior waiver audit reported the soak as `WAIVED` and exited 1 because three
other gates remained open (§6). Its generated T20 report predates the 12 h
policy and is not the current gate verdict.

## 9. Later owner decision — 12 h policy

On `2026-11-16`, the owner selected a 12 h release soak requirement. The audit
gate is now `soak_12h`, the sole active duration requirement; this policy does
not change the failed 24 h artifact
above. The initial implementation required a fresh baseline and a separate
output directory:
`admin-evidence/e5-clean-host-20261116-soak12h/`. The prior one-time waiver
applied only to the 24 h gate and is retired by this policy change. A 12 h
raw result closes the gate only after an uninterrupted window meets every
service, uptime, loss, shed, and restart criterion. The separately identified
retrospective assessment in §6 was explicitly owner-directed and is not a new
raw 12 h window.

This is a release-policy reduction, not evidence that 12 h provides the same
coverage as the historical 24 h duration. The prior 24 h failure remains
visible and unchanged.

### Temporary host protections and restore plan

The designated host was confirmed as `LAPTOP-PPN`. Before any temporary change,
the active `Acer` plan reported sleep-after `0` (Never) on AC and DC,
hibernate-after `43,200` seconds (12 h) on AC and `10,800` seconds (3 h) on DC.
The host was on AC at 100%; Windows Update active hours were start `11`, end
`3`. No Windows Update or component-servicing reboot-pending marker was found,
and no domain Windows Update policy key was present. The device is
Workplace-joined and exposes an MDM enrollment URL; no current device Update or
Power PolicyManager values were visible. Do not override any policy that
appears during the window.

For the 12 h window, the temporary reversible settings are hibernate-after `0`
(Never) on AC and active hours `22` to `11`, covering the expected window with
an hour of margin. Sleep-after remains `0` and DC hibernate remains `10,800`
seconds. Restore the original values after evaluation:

```powershell
powercfg /change -hibernate-timeout-ac 720
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' `
  -Name ActiveHoursStart -Value 11
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' `
  -Name ActiveHoursEnd -Value 3
```

Verified applied during the 2026-11-16 pre-window setup at `22:43:31+07:00`:
AC hibernate `0` (Never), active hours start `22`, end `11`; sleep-after
remains `0` on AC/DC, and DC hibernate remains `10,800` seconds. The host was
on AC at 100%.

The fresh baseline and first `IN_PROGRESS` result were recorded at
`admin-evidence/e5-clean-host-20261116-soak12h/soak-12h.baseline.json` and
`admin-evidence/e5-clean-host-20261116-soak12h/soak-12h-delta-latest.json`.
The window started at `2026-11-16T22:43:50.132711+07:00`; its earliest
12 h close is `2026-11-17T10:43:50.132711+07:00`. The initial probe showed all
four services RUNNING, daemon uptime 20.97 h, all reported loss counters 0,
`shed_overload` baseline 984 (delta 0), no SCM restarts, and `problems: []`.
This was only a start snapshot, not a PASS; the owner later selected the
retrospective assessment above. Preserve this `IN_PROGRESS` artifact unchanged.

After the window ends, evaluate with:

```powershell
python tools/host_soak_check.py `
  --start 2026-11-16T22:43:50.132711 `
  --baseline admin-evidence\e5-clean-host-20261116-soak12h\soak-12h.baseline.json `
  --hours 12 --loss-budget 3500 --shed-budget 20000 `
  --json admin-evidence\e5-clean-host-20261116-soak12h\soak-12h-delta-latest.json
```

No stress, integration, release-audit, or unrelated live checks are authorized
during the window. Restore the temporary settings after evaluation using the
commands above.
