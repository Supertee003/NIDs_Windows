# Kernel lifecycle — load, unload, cleanup, and proof boundary

> Scope: build source `6bdade2` (full SHA in `SYSTEM_MAP.json`). AEGIS-PLAN-009.
> This is a **contract and runbook index**, not a claim that a driver was loaded
> in this session. The agent session is non-elevated; no kernel object was
> touched while writing this page.
>
> The 2026-11-28 E1 audit is historical to `6bdade2`. The owner authorized
> repository development on 2026-12-09; no host/driver/soak action is authorized
> by that instruction. `WFP-STALE-BLOCK-001` is E2 source-only and deletes
> persisted provider-owned block filters at startup (`5801f55`). Minifilter
> DisconnectNotify now uses the correct client-port API (`6bdade2`, E2);
> source teardown order removes process callbacks and unregisters the filter
> before freeing the ring;
> no load, unload or signing PASS is claimed here.
>
> Closure baseline: this page closed AEGIS-PLAN-009 at `4dd3393`; that record
> stays historical. At build source `d775b4f` (2026-12-09) both drivers were
> compiled on the project Windows host with WDK 10.0.28000.0 and MSVC 14.44 —
> `aegis_wfp.sys` SHA-256 `027CA7AB245D1AA802515C6AC0C73A03E8D2E4B4E803CD598963F65E98A19645`
> and `aegis_minifilter.sys` SHA-256 `DA36F42C309597EF3E1FAC83F1979AA5FB4D7A344D90E29139B10530639E4BF1`.
> Compile success is not load, unload, signing or host qualification.

## 1. Canonical kernel surface

| Artifact | Canonical builder | Role |
|---|---|---|
| `aegis_minifilter.sys` | WDK / minifilter project under `drivers/minifilter/` | Host telemetry ingress into the 4 MiB ring |
| `aegis_wfp.sys` | WDK / callout project under `drivers/wfp_callout/` | Optional network telemetry; startup clears persisted provider block filters |
| `aegis_wfp_user.dll` | root `CMakeLists.txt` | User-mode WFP telemetry bridge (read-only in current architecture) |
| `aegis_etw_helper.dll`, `aegis_fim_helper.dll` | root `CMakeLists.txt` | Native telemetry adapters |
| `aegis_nids.exe` | `zig build` | Daemon; owns ring pull and health reporting |

Language ownership and authority follow `AUTHORITY_MAP.json`: no component in
this product authorizes a host effect (RETIRE-HOST-EFFECT-001, issue #25).
"Block"/"Drop" in rules remain policy intent; production stays observe-only.

## 2. Lifecycle contract (what a proof must show)

A valid kernel lifecycle proof at a given build source must record:

1. **Pre-state** — installed driver path, SHA-256, service state, `fltmc` state,
   daemon/Nose process state, `prevention_gate`, `host_effect_capable`.
2. **Build identity** — source commit, compiler/toolchain, candidate SHA-256.
3. **Load / unload** — exact commands and exit codes for stop, unload, copy,
   service recreate, reload; installer rollback path for both install tree and
   previous driver.
4. **Cleanup** — service removed or restored, filter detached, temporary files
   removed, and a final pre-state comparison that proves the host was restored.
5. **Negative control** — no daemon means no event injection effect; no traffic
   means no new detection rows.
6. **Evidence** — raw transcript retained outside the tracked tree with its
   SHA-256, plus a tracked record that states what the transcript proves.

## 3. What exists today

- Historical E5 records at older commits document installer unload/reload with
  27/27 checks, driver signature Valid, and rollback capture. They are
  **HISTORICAL** and do not substitute for current-source proof.
- `analysis/current-head/OWNER-RUN-HOST-PROOF-RUNBOOK-20261126.md` contains the
  prepared owner-run sequence for the current source.
- A previous elevated proof aborted during preflight before takeover; the
  record explicitly states that no E5 functional capture claim was established.
  That honesty is preserved here.

## 4. Status at `6bdade2`

| Check | Status |
|---|---|
| Kernel contract documented | E1 PASS (this page) |
| Stale WFP block-filter startup cleanup | E2 source regression PASS; host BFE behavior **NOT_PROVEN** |
| Minifilter client-port close uses Filter Manager client API | E2 source regression PASS |
| Callback drains before ring destroy | Source call order verified against documented API behavior; Windows lifecycle **NOT_PROVEN** |
| Load/unload/cleanup executed at `6bdade2` | **NOT_PROVEN** |
| Signed driver at current source | **NOT_PROVEN** (immutable release identity is `v1.1` / `466a226` / `a53eda8`; the additive `6c94b47` record verifies a release record, not a signed driver) |
| Full kernel IDS qualification | **NOT_PROVEN** |

The E2 startup-cleanup and client-port proofs are source-only and do not
promote any host evidence row. Driver load/unload, signing, and full kernel IDS
qualification remain `NOT_PROVEN`; historical dispositions do not close those
current-source gates.

## 5. Open work

Owner must run the lifecycle section elevated, attach the raw transcript
locator, and file an evidence entry at the exact build source. Agent must not
simulate `fltmc`, service control, or installer output.

---

See also: [`LIFECYCLE.md`](LIFECYCLE.md),
[`RUNTIME_CONTRACT.md`](RUNTIME_CONTRACT.md),
[`../adr/0009-kernel-ids-integrity-plane.md`](../adr/0009-kernel-ids-integrity-plane.md),
[`../../analysis/current-head/OWNER-RUN-HOST-PROOF-RUNBOOK-20261126.md`](../../analysis/current-head/OWNER-RUN-HOST-PROOF-RUNBOOK-20261126.md).
