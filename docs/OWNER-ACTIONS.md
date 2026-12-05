# Owner action card — what blocks us and what the agent can do now

**BUILD SOURCE:** `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce` (unchanged by records commits)  
**BOARD:** **5/6 PASS — `soak_24h` OPEN — NOT SHIPPABLE** (`release_signature` PASS via the owner-delegated signature at `128c7f5`)  
**STATUS:** the real `225843` finalizer verdict is `FAIL`; the window is also VOID for a runtime swap (#55). `aa3b7b0` and earlier source proofs are HISTORICAL at `c01e809`.

This page is a **decision card, not evidence**. It changes no gate, verdict, level, signature, authority or source file. `docs/PATH-TO-COMPLETE.md` holds the full sequence; this page is the short version of what exactly is waiting and what can proceed immediately.

**Records completed 2026-11-28 (owner-supplied 20-item plan):** canonical scope lock at [`docs/SCOPE.md`](SCOPE.md), per-gate detail on the current board in `release/release-status.json`, and the honest 20-item disposition with verification commands at [`analysis/current-head/AEGIS-001-020-DISPOSITION-20261128.md`](../analysis/current-head/AEGIS-001-020-DISPOSITION-20261128.md). Source-level items marked PARTIAL in that disposition remain blocked by Card B; none was promoted by this documentation work.

## 1. Split at a glance

| Bucket | Items | Who acts |
|---|---|---|
| **DONE — no waiting** | Real finalizer consumed and recorded as FAIL/VOID; verbatim artifacts + SHA-256 manifests; EVIDENCE_INDEX entries; status surfaces rebased; all local gates green; CI green; issue comments #47–#55 | Agent — complete |
| **WAITING — hard blockers** | (A) clean soak window; (B) separate owner decision on frozen #47/#50 source and a later authorized host window; (C) real E7 / signed-driver evidence only — the Ed25519 release-record signature was completed under delegation | Owner |
| **CAN DO NOW — without touching those blockers** | Re-run read-only verification; keep status surfaces honest; consume a verdict the moment a real artifact appears | Agent — on request |

No combination of local tests, documentation or static review substitutes for A/B/C. The delegated signature at `release/T20-final/128c7f5` is recorded at `analysis/current-head/RELEASE-SIGNATURE-C01E809-20261128.md`.

## 2. Card A — clean soak window (closes / fails `soak_24h`)

**Owner must do:** stop/remove the stale `214622` finalizer and the `225843` watcher; ensure exactly **one finalizer per window**; arm one fresh 24 h window with no concurrent host work, driver swap or agent I/O; leave the finalizer's real artifact at its own path.

**What the agent needs to know:** the new run directory / `result.json` path and confirmation that cleanup is done and the window is armed. The agent does not need the key or the verdict pasted into chat — it reads the artifact read-only.

**Acceptance the agent will apply (unchanged):** `verdict=PASS`, `elapsed_hours>=24`, `problems=[]`, `restore.verified=true`, counter deltas consistent with the raw transcript, and a stable binary set for the whole window. Anything else is recorded honestly as VOID/FAIL and `soak_24h` stays OPEN. No `loss_budget=3500` is added, no old PASS is reused.

**Agent's immediate next actions once A exists:** read the artifact and raw traces; byte-exact copy into tracked raw artifacts with SHA-256 manifest; apply the acceptance rule; re-run truth/summary/doc/release/final_audit; rebaseline with the real verdict; commit/push and comment #54/#55. A PASS is still only a gate input — never E7, a new signature or a new release by itself.

### 2a. Corrected handoff at `c01e809` — planning only, not evidence

The external soak pair located earlier is **HISTORICAL and must not be reused** for this build: `D:\aegis-tmp\owner_soak_start.ps1` pins `build_source=aa3b7b0…` and `loss_budget=3500` in `start.json`, and `owner_soak_finalize.ps1` inherits those values from that start artifact. `analysis/current-head/soak-466a226.ps1` targets the older published candidate (`466a226`) and its old trust anchor, and also passes `--loss-budget 3500`. Reusing any of them would recreate the build/runtime mismatch and the forbidden budget change behind STOP-THE-LINE #55.

No current-source start/finalize script has been supplied in the tree. The agent will not author, run or edit a host script. The owner must arm, by an approved mechanism they control, exactly **one** 24 h SYSTEM finalizer window whose installed binary set is verifiably the current build source `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce`, with:

- stale `214622` finalizer and `225843` watcher removed; exactly one finalizer per window;
- no driver swap, service/binary restore, agent I/O or other host work during the window;
- unchanged gate thresholds; no `loss_budget=3500`, waiver or pre-declared PASS;
- real artifacts left at their own paths: `start.json`, `baseline.json`, `soak.baseline.json`, `soak-initial.json`, `soak-final.json`, `finalize.log`, `result.json` and the raw transcript.

The owner needs to send only the run directory / `result.json` path and confirmation that cleanup and arming are complete. The agent then applies the unchanged acceptance rule in §2 and the read-only consume/rebaseline sequence in `docs/PATH-TO-COMPLETE.md` §3. This subsection changes no gate and is not soak evidence.

### 2b. Pre-arm verification gate and exact clock (added after the `20261128-051541` VOID)

Run `20261128-051541` was voided because no SYSTEM finalizer existed at the target end; see `analysis/current-head/SOAK-VOID-NO-FINALIZER-C01E809-20261128.md`. Before any new window, the owner arms the finalizer and **confirms all three gates below while the agent reads them back read-only**. The agent does not arm, run or edit host scripts.

**Clock rule (no approximation):** let `T` be `soak_start` from the new `soak-initial.json`, with microseconds removed, in the operator's local `+07:00` clock. The target end is exactly `T + 24 h`. The SYSTEM task's `-At` must equal that instant, and the final check must pass the same `T` as `--start --hours 24`. Example: preflight written at `2026-11-29T08:30:00` → finalizer at `2026-11-30T08:30:00`; a preflight at `09:00:00` → finalizer at `2026-11-30T09:00:00`. There is no valid fixed end time until a new `T` is actually recorded.

| Gate | Owner check | Required result |
|---|---|---|
| 1 | `Get-ScheduledTask -TaskName '<the task name you chose>'` and inspect its `Actions` | Task exists (`Ready`); `Execute`/`Arguments` point to a **real, existing** finalizer path and contain the new `T` — never `<your-approved-finalizer>.ps1` |
| 2 | `Get-ScheduledTaskInfo -TaskName '<same>' \| Select-Object NextRunTime` | equals `T + 24 h` exactly |
| 3 | Installed hashes, service env and preflight | `6F548AF7…` / `8C05FE48…` / `6E05AAE1…`; no `AEGIS_LOSS_BUDGET`; `AEGIS_NOSE_IFACE=\Device\NPF_Loopback`; all four services `Running`; preflight `problems=[]`, `daemon_health_state=RUNNING`, `minifilter_ring_dropped=0`, deltas `0` |

Only after all three pass may the clock be treated as running. Then leave the host untouched: no restart, copy, driver swap, agent I/O or sleep until the finalizer writes `result.json`, `finalize.log` and the transcript at their real paths. The finalizer must restore from its own backup and report the true `restore.verified`.

**When it is "finished":** at `T + 24 h` the finalizer writes the verdict. If it is a real PASS, the agent then consumes artifacts, rebaselines and re-runs the checks — allow roughly 15–30 min for that records work and another ~10 min for both CI workflows. If it is FAIL/VOID, the honest record is written immediately and `soak_24h` stays OPEN. These durations are planning estimates, not evidence.

## 3. Card B — source rebaseline decision (#47/#50/#51/#53)

**Owner must decide:** whether to authorize patch transactions for #47 items 1–3 (minifilter unload UAF/race, `FltCloseClientPort`, persistent WFP block filters) and 6 (per-file release-gate verification), plus #50 kernel/WFP, #51 network parity and #53 testing maturity; and whether a new **authorized host window** is granted for driver-load / full matrix checks.

**Agent can prepare now (no source touched):** a PATCH-ID / FLOW-ID / TARGET HEAD / TARGET FILES / TARGET SYMBOLS / IN-SCOPE / OUT-OF-SCOPE / CONTRACT / ABI / AUTHORITY / STATE / TEST / EVIDENCE skeleton per issue, per `AGENTS.md`. Each would be a separate vertical slice with its own build source and fresh verification; none inherits the void soak.

**Until B exists:** all those source files stay frozen. No guard, gate, test, skip, xfail, waiver or verdict is edited. E5 host claims stay NOT_PROVEN unless an authorized window produces them.

## 4. Card C — signature / E7 / signed driver

**Agent actions completed 2026-11-28 under explicit owner delegation:**

- the approved key signed a records-tip identity attestation
  (`analysis/current-head/OWNER-KEY-ATTESTATION-AA3B7B0-20261128.md`, verify PASS,
  digest `A810F023E1871427...`) — integrity of that record only, not a new
  release, E7, signed driver or soak credit;
- the same key signed an additional release-record tree at
  `release/T20-final/128c7f5` (SHA-256 of `SHA256SUMS`:
  `EBE91BB403BFF2488E87A9F7A2E9D78AC566B612197DBE0DFF921196FCB32501`,
  public anchor `DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=`). It contains
  build source `c01e809`; `final_audit.py --check` reports `release_signature`
  PASS with the owner anchor and 5/6 overall with `soak_24h` alone OPEN. Full
  record: `analysis/current-head/RELEASE-SIGNATURE-C01E809-20261128.md`.

No private key was tracked or printed; the owner-held seed remains at
`D:\aegis-tmp\keys\aegis-release-aa3b7b0.ed25519` and must never be pasted into
chat or committed. The immutable `v1.1` / `466a226` / `a53eda8` identity and its
`94F65BCC…` digest were not changed.

**Owner must still supply:** real HLK/catalog/Authenticode evidence for E7 or
signed drivers — or say "none". `tools/final_audit.py` has no HLK/E7 gate; a soak
PASS and the Ed25519 release-record signature do not create either.

## 5. What the agent will not do unilaterally

- Create or edit `result.json`, `soak-final.json` or any finalizer artifact.
- Touch the host, service, driver, installed binaries, scheduled tasks or a live soak window.
- Reuse the historical 36.52 h PASS for `aa3b7b0`, add `loss_budget=3500`, or relabel a FAIL/VOID as PASS.
- Sign with the owner-held key without explicit owner delegation, invent E7/HLK evidence, or expand policy/enforcement authority. Both delegated signatures above were owner-authorized; no new unauthorised signing occurred.
- Move the build source before a separate owner-authorized patch transaction.

## 6. Immediate answer

- **Still waiting:** A (one clean serialized soak window), B (separate decision on frozen #47/#50 source and any later authorized host window), C (E7/HLK/catalog/Authenticode evidence only — the delegated Ed25519 signature is complete).
- **Can do right away, without A/B/C:** re-run read-only verification and keep records honest; consume a real soak artifact the moment the owner produces one.
- **Everything else is already done** at records tip `git rev-parse HEAD` with build source `c01e809`; board 5/6, `soak_24h` OPEN, NOT SHIPPABLE.
