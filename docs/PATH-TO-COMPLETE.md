# Path to complete — historical closeout snapshot for source a03cc3f

**HISTORICAL BUILD SOURCE:** `a03cc3f8f059537f259283471452b2fa59eecd34` (ADR-0008; unchanged by
records commits; the last commit touching a runtime/build path is the
`ORPHAN-SENSOR-125` nose change)
> **HISTORICAL SNAPSHOT — NOT CURRENT PROJECT STATUS.** This closeout describes the `a03cc3f` deployment and its release/soak state. Its claim that repository-side work is complete and its owner-input table apply only to that snapshot; they do not describe the current delegated development scope. The current build source at this reconciliation is `f42a5365c83bf2540fb0e1f661a67619585e5a45`. Use [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) for current work and phase status, and `python tools/truth.py verify` for the live source stamp. The active soak constraints remain defined by [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md). Issue [#49](https://github.com/Supertee003/NIDs_Windows/issues/49) tracks stale current-facing truth labels.

**RECORDS TIP:** read `git rev-parse HEAD` for the live value (a commit cannot contain its own SHA)
**BOARD:** **2/6 open — NOT SHIPPABLE** (`release_signature`, `soak_24h`);
regenerate with `python tools\final_audit.py --check` instead of trusting this line
**ACTIVE SOAK WINDOW:** armed `2026-12-08T16:41:48` at gate budgets `0/0` on the
bundle deployed from `f9a6c2d` (source `a03cc3f`); it is **IN_PROGRESS**, checked
every 20 min by the SYSTEM task `AegisSoakMonitor_20261208`. Record and close
procedure: `analysis/current-head/SOAK-WINDOW-20261208.md`. Nothing in this page
is a PASS.
**FINALIZER:** the historical `D:\aegis-tmp\owner-soak-aa3b7b0-20261126-225843\result.json`
(`2026-11-27T22:59:23+07:00`) is **`verdict=FAIL`**, `check_exit=3`,
`elapsed_hours=24.0`, 7 problems, `restore.verified=true` — it does **not** close
`soak_24h` for this source, and neither does the 25.68 h PASS in
`admin-evidence/e5-soak-20261206/` (`build source d098b00`). **STOP-THE-LINE (#55): a stale
finalizer from the void `214622` window had already restored its pre-soak binaries
over the runtime of `225843` at `21:47:03`, so that window is VOID regardless of verdict.**

For the short decision card — what is blocked versus what can proceed now — see `docs/OWNER-ACTIONS.md`. This page is a **plan and an owner-input checklist, not evidence**. It does not close a gate, create a signature, add E7, or change a verdict. It exists so that "make everything complete" has one unambiguous meaning: every item the repository side can do is already done; the remaining items require inputs that only the owner or the external SYSTEM finalizer can supply.

## 1. Repository closures recorded for historical source a03cc3f

| Area | State |
|---|---|
| Machine-map and status reconciliation (#48/#49) | `5c69b6b`, `a77d1e0`, `f9783fd`, `512b3e7`; `TRUTH_VALID`, `SUMMARY_VALID`, `0 FAIL/0 WARN/23 total` |
| Evidence provenance (#52) | `b08ca80`: `build_source`/`historical`/`evidence_namespace` on all seven E6/E7 entries; ten transcode sidecars; logical historical namespace. 48 unresolvable pointers already carry explicit markers; none promoted to PASS |
| Documentation lifecycle / archive declarations | `dfc7822`, `1df890a`, `43fd661`: frozen signed records, root handoffs, case-only doc aliases, post-audit disposition §11 |
| Onboarding | `410aa6f`: `docs/START-HERE.md` is the single developer index |
| Issue hygiene | #47–#54 all have explicit status comments; #55 is the STOP-THE-LINE issue for the mid-window runtime swap; no skip/xfail/relaxation added |
| Verification at build source `a03cc3f` | `OK - 708 artifacts ... source_commit=a03cc3f`; `TRUTH_VALID`, `SUMMARY_VALID`, `evidence_debt` 0 unnamed product files; `final_audit.py --check` with the owner anchor = `NOT SHIPPABLE (2/6 gates open: release_signature, soak_24h)`. The `c01e809` proofs (`AEGIS-004A-CODEC-STRICT-E2-20261128.md`, `AEGIS-008-SENSOR-E2-20261128.md`, `AEGIS-003-HEALTH-ADDITIVE-E2-20261128.md`, `AEGIS-004B-V1-GATES-E2E3-20261128.md`, `RELEASE-SIGNATURE-C01E809-20261128.md`) are HISTORICAL at this source: they prove those bytes, not these. No waiver or gate change. |

| CI reconciliation | Both workflows green at `e20f46f` (46056163773/46056163713), `9aef957` (46057895696/46057895645), `128c7f5` (46063152181/46063152110), `f5c9b1a` (46065310283/46065310315), `f467f54` (46066944920/46066945019), `d595b2f` (46070411876/46070411975), `44ea815` (46210623194/46210623074) and `f33431d` (46210771841/46210771797, `gh run watch --exit-status` 0). The `6de0184` AEGIS CI failure was a records-level invalid evidence level, fixed before `e20f46f`; see `analysis/current-head/CI-RECORDS-CLOSEOUT-20261128.md`. Unpushed source/rebaseline commits have no CI run and are not credited. |

The full non-host pytest at `c01e809` is `1519 passed, 1 skipped, 18 deselected, 27 subtests passed in 181.42s (0:03:01)`. It is **E2** only: it excludes `host_live` tests and `tests/test_e2e.py`; it is not a host, soak, signature or E7 proof.

## 2. External inputs listed for that historical closeout

| Owner input | Closes / enables | Why the agent cannot supply it |
|---|---|---|
| **1. 24 h of wall clock on the armed window, then an honest close record** | `soak_24h` gate | **Armed, running.** The window started `2026-12-08T16:41:48` on the `a03cc3f` bundle with gate budgets `0/0`, and the SYSTEM task `AegisSoakMonitor_20261208` checks it every 20 min (checker + fail-closed guard + latch) and writes `soak-24h-final.json` on PASS. What remains is 24 h of uptime, no restart/swap/driver reload, and a close record that reports what the artifacts actually say. Any restart, swap or non-zero delta voids it; the 25.68 h PASS at `d098b00` does not transfer. |
| **2. Rebaseline decision + later authorized host window** | #47 P0 items 1–3 and 6, #50, #51, #53 source/CI/test work | These are SOURCE_PATHS and STOP-THE-LINE items. Changing them now would move the build source and invalidate the running soak and all current-source evidence. Each fix needs a PATCH-ID / FLOW-ID / IN-SCOPE / OUT-OF-SCOPE / CONTRACT / ABI / AUTHORITY / STATE / TEST / EVIDENCE transaction per `AGENTS.md`. |
| **3. Real E7 / signed-driver evidence** | E7, Authenticode/catalog/HLK signing | The owner delegated the Ed25519 release-record signature on 2026-11-28 (`release/T20-final/128c7f5`, digest `EBE91BB4…`); that closes `release_signature` only. The private key remains outside the tree and is the owner's custody responsibility. The signature covers `SHA256SUMS`, not driver bytes; `tools/final_audit.py` has no HLK/E7 gate. A soak PASS does not create E7, a new release identity or driver signing. |

No combination of passing tests, documentation edits or static review substitutes for the remaining owner/time inputs. The delegated signature is recorded at `analysis/current-head/RELEASE-SIGNATURE-C01E809-20261128.md`.

### 2a. Paths located by read-only inspection (no owner input needed to find them)

| Item | Located path | State |
|---|---|---|
| Finalizer directory | `D:\aegis-tmp\owner-soak-aa3b7b0-20261126-225843\` | Exists |
| Finalizer verdict (old window) | `...\result.json` | **Present and FAIL** (`2026-11-27T22:59:23+07:00`, `check_exit=3`, 7 problems); independently VOID for the `21:47:03` runtime swap. Creating or editing it by hand would be fabrication. A fresh verdict must come from a new owner-armed SYSTEM window. |
| Finalizer progress (old window) | `...\finalize.log` | Historical heartbeat only; the finalizer already wrote its FAIL verdict. The log labels hours `Z` but its filesystem `LastWriteTime` matches `+07:00`, so treat these stamps as the operator's local clock rather than UTC. |
| Inputs and raw transcript | `...\start.json`, `...\baseline.json`, `...\soak.baseline.json`, `...\soak-initial.json`, `...\preflight_0.json`, `...\transcript.txt`, `...\nose.stderr.txt`, `...\minifilter_before.json` | Present; read-only evidence of the running window. |
| Pinned binaries in `...\backup\` | `aegis_nids.exe`, `aegis-nose.exe`, `aegis_pep.dll` | Present; do not swap or rewrite during the window. |
| Owner release key | `D:\aegis-tmp\keys\aegis-release-aa3b7b0.ed25519` (32 bytes) | Present and owner-held. Used only under explicit owner delegation on 2026-11-28 to sign `release/T20-final/128c7f5`; no private-key bytes were copied, committed or printed. Only `DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=` is recorded. |

### 2b. STOP-THE-LINE event at `2026-11-27T21:47+07:00` (issue #55)

Read-only host inspection found that the previously void window `20261126-214622` still had a live finalizer. It wrote `D:\aegis-tmp\owner-soak-aa3b7b0-20261126-214622\result.json` at `21:47:03` with `check_exit=3`, `verdict=FAIL`, `elapsed_hours=24.0`, six problems (daemon restarted mid-soak, `DEGRADED`, process-generation change, `queue_dropped_total` +238597, `minifilter_ring_dropped` +3336713, `minifilter_pipeline_dropped` +58970) and `restore.verified=true`. That restore put the pre-soak binaries back into `C:\Program Files\AEGIS NIDS\runtime`: `FBD9BDB3…`, `AEAB9B63…`, `870CB962…`. Window `225843` had swapped in the pinned `aa3b7b0` hashes `6F548AF7…`, `8C05FE48…`, `6E05AAE1…` at `22:59` on `11/26` and was still heartbeating to `22:59:10`; installed hashes read at `21:48:01` are the old baseline. This is a build/runtime mismatch and a silent runtime swap during a live window. The scheduled task `AegisNidsSoakFinalize_20261126-225843` is no longer listed; only a watcher process remains. An owner-side elevated run of `owner_soak_start.ps1` at about `21:46` created no new run directory and no task, so no clean replacement window exists. Consequences: `225843` is VOID for current-source soak evidence; `soak_24h` remains OPEN; the board remains 5/6 NOT SHIPPABLE; no PASS/E5/E7/signature/driver-load claim follows. Owner must serialize finalizers and re-arm a single clean window before any further host action. The verbatim FAIL artifacts (byte-exact copies with SHA-256 equality proof) and the full account are at `analysis/current-head/SOAK-VOID-LATE-FINALIZER-GAPS-FIRST-AA3B7B0-20261127.md` and `analysis/current-head/raw-aa3b7b0-20261126/soak-void-gaps-first-late-finalizer/`; they are recorded in `EVIDENCE_INDEX.json` as `E0` with `result=FAIL_RECORDED_NO_EVIDENCE_CREDIT`.

### 2c. Real `225843` finalizer verdict — FAIL at `22:59:23`

The window's own finalizer did run and wrote `result.json` at `22:59:23`. Its verbatim verdict is **`FAIL`** (`check_exit=3`, `elapsed_hours=24.0`, `problems` 7 items: daemon uptime `1.2h`, `DEGRADED`, generation change, and deltas `queue_dropped_total` +115976, `nose_frames_dropped` +4904, `minifilter_ring_dropped` +6889891, `minifilter_pipeline_dropped` +29120) with `restore.verified=true` and `errors=[]`. It fails three of the #54 acceptance conditions (`verdict=PASS`, `problems=[]`, meaningful counters), and it is independently VOID because of the `21:47:03` runtime swap. Verbatim artifacts: `analysis/current-head/SOAK-225843-FINALIZER-FAIL-AA3B7B0-20261127.md` and `analysis/current-head/raw-aa3b7b0-20261126/soak-225843-finalizer/`. `soak_24h` remains OPEN; the board remains 5/6 NOT SHIPPABLE.

### 2d. Current-source window `20261128-051541` — VOID, no finalizer artifact

The owner-armed `c01e809` window started clean at `2026-11-28T05:24:00` with pinned runtime hashes (`6F548AF7…`, `8C05FE48…`, `6E05AAE1…`), `loss_budget=0`, `problems=[]` and zero deltas. The only later snapshot, `soak-final.json`, is itself `verdict=IN_PROGRESS` at `elapsed_hours=0.1` (`05:30:10`). At `2026-11-29T08:00:09` there was **no** `result.json`, `finalize.log`, `start.json`, `baseline.json` or `transcript.txt`; no finalizer task was listed by `Get-ScheduledTask`/`schtasks`; no matching task XML, scheduled job or service existed; and the installed runtime was still the pinned `c01e809` set, so no verified restore occurred. The window is **VOID** — `soak_24h` stays OPEN and the board stays 5/6 NOT SHIPPABLE. Verbatim copies with SHA-256 equality: `analysis/current-head/SOAK-VOID-NO-FINALIZER-C01E809-20261128.md` and `analysis/current-head/raw-c01e809-20261128-051541/`. Before any new window, the owner must arm exactly one SYSTEM finalizer with a real script path and confirm the task exists **before** starting the clock; the agent does not arm or touch the host.

## 3. Exact sequence once those inputs exist

1. Read the finalizer result and evaluated soak JSON from their actual paths. Validate the four criteria and counter deltas; do not reuse `soak-24h-f4cde3c-final.json` and do not add `loss_budget=3500`.
2. If accepted, copy result and raw traces into tracked `admin-evidence/` and raw artifacts with hashes; do not transcode or edit values silently. If VOID/FAIL, record that verdict and keep the gate OPEN.
3. Re-run `python tools/final_audit.py --check` with the owner anchor. Revert generated `docs/gates/T20_100pct_audit.{json,md}` drift before any interim commit; regenerate deliberately only with the new artifact in place.
4. Re-run `python tools/truth.py verify`, `python scripts/check_summary.py`, `python scripts/doc_checker.py`, `python tools/release_engineering.py --verify`, and the targeted doc-truth/release tests. Record exact outputs.
5. Rebaseline machine maps, `CURRENT-HEAD-CLOSEOUT-AA3B7B0-20261126.md`, `release/release-status.json`, `docs/gates/PRODUCTION_READINESS.md` and the deep audit report with the real verdict and final records HEAD.
6. Only after that, take owner decisions on #47/#50/#51/#52/#53 as separate patch transactions. Product fixes require a new build source and fresh verification; they do not inherit the soak result.
7. Schedule a new authorized host window for any driver-load/cleanup or full-matrix claim. Do not infer it from static review or from the previous narrow proofs.
8. The owner-delegated Ed25519 release-record signature is already complete at `release/T20-final/128c7f5`; E7 and signed drivers remain **separate work items** backed by real HLK/catalog/Authenticode evidence. None is created by step 1–7 automatically.
9. Commit/push records-only changes, confirm a clean tree and `origin/main == HEAD`, and watch both CI workflows to completion.

## 4. Invariants that must not be traded to reach "complete"

- Exact strings stay untouched: `| Host-evaluable | 22/23 |`, `**22/23** — R2003 blocked by FN-1`, `host-evaluable coverage (R2003/FN-1)`.
- No guard, test, skip, xfail, waiver, threshold, gate or verdict is relaxed or edited to hide a failure.
- No fabricated `PASS`, `E5`, `E6`, `E7`, signature, soak result, driver load or release identity.
- Published identity remains `v1.1` / `466a226` / `a53eda8` with anchor `DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=`; no private key in the tree.
- `CLOSED as documented gap` remains `NOT_RUN` / `NOT_PROVEN` underneath; narrow E5/E6 proofs are not the full 23-rule host matrix.

## 5. What "complete" looks like

- A real finalizer artifact has been consumed and honestly recorded (PASS or VOID/FAIL).
- The board is 6/6 **only if** a valid PASS artifact exists and the rebaselined checks pass; otherwise it stays 5/6 NOT SHIPPABLE.
- Every issue #47–#54 has either an owner-authorized patch transaction with evidence or an explicit accepted-limitation disposition.
- E7, signed-driver and reproducible-build claims exist only with their own real evidence — or remain explicitly `NOT_PROVEN` / `NOT_RUN`.
- `docs/START-HERE.md` and this page are updated to the final records tip; CI is green; the tree is clean.

Until input 1 exists, the honest answer to "is it complete?" is **no** — not because repository work is missing, but because the evidence and authority are external.
