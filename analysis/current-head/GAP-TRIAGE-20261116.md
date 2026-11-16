# GAP-TRIAGE-20261116 — eight open non-release entries, one closed, three release blockers

**Created:** 2026-11-16
**Build source:** unchanged (`7c604d5`). This is a records pass; nothing here is
in `RUNTIME_PATHS`, so `SOAK2-20261115` stays valid.
**Window observation (earlier triage snapshot; not live):** `16:50:31` start,
`7.19 h / 24 h`, scheduled to close `2026-11-16T16:50:31`. `dropped_total`
1387 (budget 3500), `shed_overload` 0, `depth` 0 — static since the one burst
at that observation. This predates the later 00:42 / 7.85 h sample in
`SOAK2-CLOSEOUT-20261116.md` §2; neither sample is the gate verdict.

---

## 1. Historical pre-closeout release gate snapshot: one open gate

The earlier T20 snapshot, before the 24 h closeout, reported:

| Gate | Owner | State |
|---|---|---|
| `truth_artifacts` | none | PASS |
| `component_audit` | none | PASS (66/66 modules) |
| `release_signature` | owner | PASS (`release/T20-final/9ebee9b`, contains `7c604d5`) |
| `clean_host_e5` | owner | PASS |
| `evidence_debt` | none | PASS (0 unnamed) |
| **`soak_24h`** | **time** | **IN_PROGRESS at this earlier snapshot** |

This is a recorded snapshot, not a live check; the closeout remains DRAFT with
`PENDING-GATE` values. Under this snapshot, no runtime code work is outstanding
for this release. Non-release gaps and out-of-scope lab evidence remain below.
Under the active policy, a runtime-path edit invalidates the soak evidence and
requires a fresh 12 h window.

**Later result and policy decision (2026-11-16):** the original 24 h artifact
returned `FAIL` at 24.95 h elapsed with daemon uptime 16.03 h; it remains
unchanged and historical. The owner selected a 12 h requirement, represented
by `soak_12h`. At the owner's later direction, a separate derived record
evaluates the post-reboot 16.03 h run as a 12 h PASS using source-defined
zero-initialized counters and conservative absolute-counter bounds:
`admin-evidence/e5-clean-host-20261115-soak2/soak-12h-derived-post-reboot.json`.
The 24 h FAIL remains unchanged. The separate baseline attempt at
`2026-11-16T22:43:50+07:00` remains `IN_PROGRESS` and is superseded for the
gate; both of its artifacts are preserved. The audit still has other open
release gates, listed in the closeout.

The regenerated T20 board reports `soak_12h` PASS from the derived record and
`component_audit` PASS after both WDK driver outputs were built in this
worktree. `release_signature` and `clean_host_e5` remain OPEN; the release
audit exited 1, so this is not a shippable release. The build outputs are not
host installation or driver-load evidence.

Host facts recorded at triage time (not rechecked for this inventory pass):

```
$ aegisctl.py readiness
{"ready": true, "degraded": false, "overall_gate": true, "state": "RUNNING",
 "rules_loaded": 23, "policies_loaded": 6, "worker_gate": true, ...}

$ aegisctl.py enforce status
{"enforcement_mode": "detection-only", "prevention_gate": "closed",
 "tier3_enforcing": false, "host_effect_capable": false, ...}
```

`readiness` was reported as degraded-by-QLOSS in earlier records; it was clean
at that observation. The detection-only invariant was also observed then; this
inventory reconciliation makes no new live-host claim.

## 2. Eight open non-release entries, triaged

The current `EVIDENCE_INDEX.json` marks eight non-release entries OPEN; #7 is
retained as a CLOSED entry for the audit trail. `SOAK-SHED-001` is a separate
release gate, not a backlog gap. The #3 roll-up overlaps the loopback work in
#8, so the count is entries, not unique underlying blockers.

| # | Gap | Level | What remains | Price | Release impact |
|---|---|---|---|---|---|
| 1 | `EVI-G2-PEP-CACHE-001-LAB-20261023` | E5 — OPEN in EVI | PEP cache swap, direction verify, duplicate canary, unblock, base restore | enforcement lab: second host + PEP DLL swap + proof filter | none — enforcement evidence is out of scope for the detection-only product |
| 2 | `IDS-L7-003-20261031` | E2→E5 — OPEN | one live L7 protocol anomaly (HTTP/DNS/TLS/SMB); the R2003 TLS false positive is not an anomaly proof | **one RB-022 window**, after the soak | none |
| 3 | `KIDS-002-20261101` | E2 — OPEN roll-up | remaining loopback test split overlaps #8; other subitems have later evidence but the roll-up is not closed | resolve remaining subitems; avoid duplicating #8 | none |
| 4 | `E5-RECHECK-STALE-IMAGE-20261101` | E1 — OPEN | installed-image mismatch is resolved; current-source Kali canary on the hash-matched installed image remains | lab peer/canary window (RB-021/RB-022) | none |
| 5 | `GAP-QLOSS-ISOLATION-002` | E2/E5 — OPEN | isolation half is closed at E5; storm-source excess loss/FIM ingress reduction remains | `src/` change + **new 12 h soak** | none |
| 6 | `ADR-0012-DUP-RATIO-E5-20261108` | E5 — OPEN | identity of repeated events is unverified; no safe coalescing decision yet | resolve identity, then measure under an approved probe | none |
| 7 | `DETECT-L4-001` | E5 — CLOSED | E5 proof: one rule, interface, and stimulus class; see `DETECT-L4-001-20261116.md` and §6 | closed | none; bounded proof, not a release gate |
| 8 | `CAPTURE-LOOPBACK-001` | P2/E4 — OPEN | loopback capture unavailable on this install; selected scope is daemon loopback support | defer implementation until the current soak/candidate is frozen; then implement and validate separately, with its own soak/release qualification; the isolated-worktree xfail is not integrated or host-validated | not part of this candidate; qualify after the current release gate |
| 9 | `RULE-LAYER-SCOPE-001` | P3/E1 — OPEN | prevent `KERNEL_PROCESS` rules from matching network payload bytes; all observed rows were non-enforcing | choose layer-scoped matching or skip undecoded payloads; add regression pin; source change is v1.1 | none for this detection-only release; alert-quality issue |

### Separate historical finding: `SOAK-SHED-001`

The EVI entry remains OPEN for the prior failed window. The original raw
artifact is `FAIL`; the derived `soak_12h` result does not rewrite it or close
this historical finding. The T20 snapshot above predates the 12 h policy and
derived assessment. This is not a separate current release gate or an
additional non-release gap.

### Inventory scope and provenance

The current EVI inventory has nine `OPEN` entries: eight non-release entries
above plus `SOAK-SHED-001`. `GAP-STATUS-001-20261114.md` reports 12 OPEN at its
2026-11-14 classification snapshot; that count is historical, not the current
inventory. This is an inventory reconciliation against the linked records, not
an exhaustive revalidation of every known gap. `CLOSED_AT_RECORDED_HEAD` in the
EVI means historical evidence not rechecked at the current tree; do not count
those entries as current defects or as current closures.

### 2.1 Evidence update: #7 closed at E5; #2 remains cheaper than its record suggests

The #7 rationale and next-action note below are retained from the original
triage. Its planned proof was completed at E5 afterward (see §6), superseding
that next-action; do not count `DETECT-L4-001` as open.

**#7 `DETECT-L4-001`.** The record says the scan result is "intermittent" and
cannot be pinned with a loopback stimulus. Both halves are now explained:

* loopback is a different Npcap device from the one nose opens, so a loopback
  stimulus can never reach the L4 matcher on this install (`CAPTURE-LOOPBACK-001`);
* the L4 gate requires `ev.source == .capture_npcap`, and the canonical nose path
  satisfies it via `legacySourceFor(.npcap_sensor)` (`event_queue.zig:480`), with
  TCP flags on the `ContextFlags` lane.

So the missing stimulus was an external scan across the sensor's own link — which
is exactly what `tools/lab_attack_window.py` measures in four minutes. This was
the planned next proof at triage time; the E5 closure in §6 supersedes that plan.

**#2 `IDS-L7-003`.** Its blocker is "live L7 hit never observed", and its premise
("direct Npcap is the only ingress with full Ethernet payload") stopped being
true at wire v3: `nose/capture.go:captureAttachment` attaches up to 1,024 bytes
and `event_processor.zig:341` runs the anomaly checks for any `.capture_npcap`
event with a payload. A malformed HTTP request from a bridged Kali to a listener
on this host is therefore enough — no lab interface, no restart.

The stale comment at `event_processor.zig:335` still asserts the old premise.
Fixing a comment is a `src/` edit and would reopen the soak, so it is queued for
the v1.1 patch set, not for this release.

### 2.2 Out-of-scope evidence and next-release work

**#1** is enforcement-lab evidence, and the product ships detection-only
(`prevention_gate: closed`, `tier3_enforcing: false`, `host_effect_capable:
false`). It is retained as a lab artifact, not as a shipping defect.

**#5**, **#6**, and **#9** are source-level v1.1 work; any such source change
before the gate closes would reopen the soak. `#5`'s isolation half is already
closed at E5; what remains is total loss under a storming FIM source. The
earlier triage snapshot recorded `shed_overload` 0 and 1387 drops of a 3500
budget, all from `source_quota_shed` in one burst; this is not a live load
statement.

**#8** has a selected scope: daemon loopback support. Defer implementation
until the current soak/candidate is frozen. It then needs its own implementation,
validation, and soak/release qualification; the test xfail does not close the
capture gap.

**#8 implementation prep (source-only):** `daemon.zig` enables optional direct
Npcap capture only when `AEGIS_DAEMON_IFACE` is set and its selector is proven
disjoint from the exact `AEGIS_NOSE_IFACE` passed to Go Nose. The active
`packet_callback` assumes a 14-byte Ethernet header and receives no adapter DLT.
The separate `NpcapSensor`/`parsePacketDLT` path handles `DLT_NULL` only for
`AF_INET` (as well as `DLT_EN10MB` and `DLT_RAW`), but is not the active direct
callback. This is source inspection, not a live-host finding; DLT/address-family
support and event provenance/dual-ingress behavior need implementation tests
and host validation after the current candidate freezes.

**#9** is an alert-quality issue: `RULE-LAYER-SCOPE-001` records ordinary TLS
bytes matching a `KERNEL_PROCESS` rule, with `host_effect_confirmed` false.
The EVI leaves the implementation choice open between layer-scoped matching and
skipping undecoded payloads; this triage does not choose between them.

**#3** is a roll-up entry whose listed blockers have partly closed since it was
written (XDR-005 E5, `clean_host_e5` PASS, `readiness` clean). Its remaining
teeth are the loopback test split, which is the same item as `#8`.

## 3. Checks recorded at triage time (not rerun for this reconciliation)

The results below were recorded as soak-safe at triage time. None was rerun for
this inventory reconciliation.

| Check | Result |
|---|---|
| `truth.py verify` | `TRUTH_VALID`, artifacts carry `7c604d5`, source clean |
| `pytest tests/release tests/tools/{test_lab_attack_window,test_runbooks,test_sign_release}.py` | **225 passed** |
| `aegisctl.py readiness` | `ready: true`, `degraded: false` |
| `aegisctl.py enforce status` | detection-only, gate closed, no host effect |
| `queue.stats` | `dropped_total` 1387 (static), `shed_overload` 0, `depth` 0 |
| capture path | Wi-Fi `\Device\NPF_{5FD31C6E-…}` → `192.168.1.39`, `+5219` frames / 5 s |
| CI triggers | delivery branch now runs CI (`00455ba`) |
| soak gate rehearsal (`--hours 7`, no artifact written) | verdict `PASS`, `elapsed 7.21 h`, `daemon_uptime 7.77 h`, `problems []`, `scm_restarts []`, health `RUNNING` |

The rehearsal is the important one: every criterion in `evaluate()` — services
RUNNING, daemon uptime covering the window, no `DEGRADED`, all loss counters
within 3,500, `shed_overload` 0, no SCM 7031/7034 — already passes at 7 h. The
only thing the closeout adds is the 24 h clock. It is a rehearsal with a 7 h
requirement, **not** a 24 h result, and no artifact was written for it.


## 4. The post-soak sequence, in order

Nothing here may start before `2026-11-16T16:50:31`. The canonical procedure,
exact command, and stop conditions are in
`analysis/current-head/SOAK2-CLOSEOUT-20261116.md` §6. The order is:

1. Run the §1 host gate command after the window ends. Its raw verdict and
   measurements are authoritative at
   `admin-evidence/e5-clean-host-20261115-soak2/soak-24h-delta-latest.json`.
   Missing, unreadable, non-`PASS`, or nonzero results stop the sequence; do
   not claim the soak or release gate passed.
2. On `PASS` only, complete the closeout from that JSON and add/update its
   traceability entry and count in `EVIDENCE_INDEX.json`. The index is not the
   gate verdict; `tools/rebuild_truth.py` stamps it but does not create entries.
3. Run `python tools/final_audit.py --release-check`. It checks truth and
   evidence-debt inputs, reads the raw soak artifact, then generates
   `docs/gates/T20_100pct_audit.json` and `.md`. The JSON is authoritative for
   the release-gate rollup; the Markdown is its rendered summary. Continue
   only on exit 0 with all six gates passing; otherwise stop at the named
   open gates. There is no separate T20 regeneration step.
4. Run `python tools/rebuild_truth.py`, then
   `python tools/truth.py verify` to refresh/verify generated truth after T20
   writes. Stop on any failure; if truth fails, correct it and regenerate T20
   before claiming release readiness.
5. After an owner-authorized commit of the intended records, including any
   modified manifest-listed inputs, run
   `python tools/release_engineering.py --refresh-digests`, then
   `python tools/release_engineering.py --verify`. Refresh refuses modified
   tracked files already listed in the manifest; it writes
   `build_manifest.json`, which must then be committed and verified in its
   committed state with a repeat `--verify`. Do not refresh uncommitted inputs.
6. Run the required full battery and host-live checks against the frozen
   candidate; any source/build change invalidates the soak and requires a new
   window. Stop on any failure.
7. Release tagging, push, and merge remain separate owner decisions; a passing
   soak or board does not imply authorization.

The closeout artifact, evidence index, T20 JSON, and digest manifest have
distinct roles: raw gate values, evidence traceability, release rollup, and
committed-file integrity, respectively. Neither this triage nor the closeout
Markdown overrides a raw gate artifact or the generated T20 JSON.

### 4.1 Recorded `host_live` expectations, before the batch is run

`pytest -m host_live --collect-only` selects **18 tests in 6 files**. Three of
them cannot be green on this host, and that is a property of the tests, not of
the product:

| Test | Expected | Why |
|---|---|---|
| `test_e6_l4_scan_detection::test_a_syn_scan_is_tagged_by_an_l4_rule` | `xfailed` | deliberate `xfail(strict=True)` tripwire for `DETECT-L4-001` |
| `test_e6_attack_burst::test_a_localhost_port_scan_is_captured_and_scored` | non-strict xfail in this isolated worktree only | asserts an *anomaly* from a 127.0.0.1 scan; this xfail is not integrated or host-validated and does not close `CAPTURE-LOOPBACK-001` |
| `test_driver_build::test_the_driver_builds[...]` | `skipped` if the WDK is absent | WDK presence, not product behaviour |

The 150-port loopback scan is **not** run before the window closes: it is the one
stimulus this host cannot observe, so it can only cost headroom. The selected
scope is daemon loopback support, not a test-only workaround. Keep the gap open
and defer runtime implementation until the current release gate is closed and
the candidate frozen; then perform the feature's own implementation,
validation, and soak/release qualification.


## 5. What must not happen before the window closes

| Forbidden | Why |
|---|---|
| Any `src/`, `nose/`, `brain/`, `shared/`, `drivers/` edit | runtime commit → new build → window invalid |
| `sc.exe stop/start AegisNids` (or any service restart) | uptime gap → `evaluate()` fails |
| Kali boot + flood | burns the 2,113-drop headroom the closeout needs |
| Port scans, `zig build test`, full `pytest` | same headroom |
| Editing `admin-evidence/**` by hand | evidence is producer-owned; a hand-edit is a fabrication |

---

## 6. Postscript (2026-11-16, 00:20 local / 17:20Z)

Two things changed after this triage was written, in the same night:

1. **#7 `DETECT-L4-001` is closed.** A 40-port SYN burst to TEST-NET over the
   Wi-Fi NIC produced exactly one R9006 row; a 10-port control produced none.
   Record: `analysis/current-head/DETECT-L4-001-20261116.md`; artifacts:
   `admin-evidence/lab-l4-testnet-20261116/` and
   `admin-evidence/lab-l4-testnet-negative-20261116/`.
2. **That proof ran inside the window.** §5 above says "Port scans … same
   headroom", and `SOAK2-20261115.md` says no live gates before 16:50. Both were
   broken in letter. The measured cost was 0 drops / 0 shed / 0 quota_shed in
   both windows, and the soak gate still reports `problems []`, `scm_restarts []`
   at 7.4 h — but the deviation is recorded in §6 of the detection record rather
   than hidden. **Owner decision, 2026-11-16 ~00:25 local: keep the window**;
   the closeout must state the deviation, and no further scan or gate runs before
   16:50:31.

The control also found `RULE-LAYER-SCOPE-001` (P3, v1.1): the AC matcher applies
`KERNEL_PROCESS` payload rules to TLS bytes, so R2003 fires on ordinary HTTPS. It
does not affect the L4 proof, but it is exactly why "a row named our IP" is a weak
signal on its own.

