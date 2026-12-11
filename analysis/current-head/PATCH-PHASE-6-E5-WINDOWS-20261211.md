# Phase 6 Windows E5 qualification — executed window record

**PATCH-ID:** `PHASE-6-E5-QUALIFICATION-001`
**FLOW-ID:** `DEPLOY-QUALIFY-001` / `LIFECYCLE-001`
**Date:** 2026-12-11
**Build source:** `bc213cce3a7a033585d4d52ead690e4c8847673b`
**Records HEAD at execution:** `b41bb45f27e81d9f818d2145de9eb63db43fa633`
**Host:** `LAPTOP-PPN`, Windows 11 Home 10.0.26300, x64, user `User` (elevated windows via UAC)
**Authority:** detection-only / observe-only. `health.authority_model = DETECTION_ONLY_NO_HOST_EFFECT` observed live throughout.
**Signing:** lab test-signing chain (`CN=AEGIS Test Signer`, trusted machine root). Production EV signing remains owner-held (Phase 7).

## Executed windows (raw artifacts under `admin-evidence/phase6-e5-20261211/`)

- `phase6_window1.ps1` → `window1/` — driver swap + canonical bundle deploy
- `phase6_window2.ps1` → `window2/` — **VOID** (mis-ordered unload; preserved as evidence)
- `phase6_window2b.ps1` → `window2b/` — correct-order unload/reload cycles
- `phase6_window3.ps1` → `window3/` — aggregator upgrade, sensor reconnect, lifecycle cycles
- Non-elevated proofs → `baseline/`, `sensors/`, `golden/`, `permissions/`, `persistence/`

## Row dispositions

| Row | Disposition | Evidence |
|---|---|---|
| E5-01 baseline | **PASS** | `baseline/` (services, drivers, tasks, processes, hashes; pre-change installed driver digests 38EE33DE…/5F4FDF3B…) |
| E5-02 package identity | **PASS** | `window1/deploy-bundle-*/deploy.json` + manifest read-back (16 artifacts, source_commit=bc213cc, all SHA-256 verified stage==installed) |
| E5-03 WFP install | **PASS** | signed current-source `aegis_wfp.sys` (SHA-256 DE6BC40B…) installed to System32\drivers, signature Valid, RUNNING |
| E5-04 WFP load/unload | **PASS** (ordering contract) | `window2b/`: unload 61 ms / 107 ms, reload clean ×2. **Contract discovered:** unload requires the user-mode WFP session released first — unload with a live daemon session leaves STOP_PENDING >60 s (preserved in `window2/transcript.txt`); STOP_PENDING completed within the next observation instant after daemon exit. Issue #50 updated with this disposition. |
| E5-05 minifilter install/load | **PASS** | RUNNING with current signed `aegis_minifilter.sys` (9DE36CBA…), instance state captured via `fltmc` |
| E5-06 minifilter unload/teardown | **PASS** | `window2b/`: unload 63 ms / 80 ms ×2, no stuck unload, ring counters reset and zero-loss verified post-cycle |
| E5-07 native DLL loading | **PASS** | canonical path loads ETW/FIM/WFP-user + PEP + bridge DLLs inside the daemon (health `deps` all RUNNING); bridge harness 37/37 against the freshly built `aegis_ipc.dll` |
| E5-08 ETW ingress | **PASS** | `sensors/etw-proof.txt` (observe-only, forensic_verified=true, no host effect) |
| E5-09 FIM ingress | **PASS** | `sensors/fim-proof.txt` (marker fixture, canonical event expected, no enforcement) |
| E5-10 WFP telemetry ingress | **PASS** (bounded control) | `sensors/health-before/after.json`: +155 packets captured → pipeline, in==out, dropped 0, degraded false, no host effect. Hostonly Kali-VM variant remains NOT_PROVEN (external dependency). |
| E5-11 Go Nose ingress | **PASS** | same before/after pair; sensor bound to real adapter (iface 2037579089, loopback=false), zero loss counters |
| E5-12 cross-layer golden path | **PASS** | `golden/`: events tail shows runtime_id + event_id + ids_receipt_hash; `forensics verify` integrity=ok (verified=true, 21,026 records live at closeout) |
| E5-13 permission negatives | **PASS** | `permissions/`: `block add` refused (`UNAVAILABLE_NOT_IMPLEMENTED`, no PEP-WFP postcondition); non-elevated `net stop AegisNids` → Access denied; stale aggregator `/api/purge` POST observed 200 pre-upgrade and **410 Gone** post-upgrade |
| E5-14 disconnect/reconnect | **PASS** | `window3/`: sensor process killed, supervised reconnect ≤10 s, health green |
| E5-15 shutdown/lifecycle | **PASS** | `window3/`: 2 stop/start cycles, daemon exit 4,631 ms / 4,667 ms (bounded), no orphan processes, health RUNNING zero-drop after each |
| E5-16 persistence/rotation | **PASS** (scoped) | `persistence/`: live forensic ring rotation active (oldest seq overwritten, retained=16384), chain verify ok. 100 MB×7 file-sink rotation remains E2-proven (not re-exercised on the live host). |
| E5-17 upgrade | **PASS** | prior installed bundle (2026-12-09 deploy) upgraded in place to current source with full runtime+manifest backup (`window1/deploy-bundle-*/backup/`), health green post-upgrade |
| E5-18 rollback | **NOT_PROVEN** | backup preserved; rollback re-execution not performed in this window |
| E5-19 uninstall/cleanup | **NOT_PROVEN** | requires its own window on the qualified host |
| E5-20 reinstall/recovery | **N/A** | not required by this window's declared matrix |
| E5-21 browser/operator proof | **NOT_PROVEN** | issue #65 (CSRF mitigation) still open; no browser artifact captured |
| E5-22 final closeout | **PASS** (host state) | host restored to qualified RUNNING state; baseline comparison in `window1/final-*` + `window3/health-final.json` |

## Findings recorded during the window (stop-condition-resolved)

1. **Stale aggregator binary** — the deployed `aegis-aggregator-service.exe` predated the
   `/api/purge` hardening (`252eaec`): live POST returned 200 instead of 410. Root cause of the
   rebuild: `service_main.go` is behind the `service` build tag; a plain `go build` produces the
   console main, which never talks to SCM (service start timed out 1053). Correct build is
   `go build -tags service`. **build_truth.json only records the console target
   (`go_aggregator_support`), not the service target — recorded as a build-truth gap.**
2. **WFP unload ordering** — unload requires released user-mode WFP session (E5-04 contract).
3. **Stale file lock on `dist/aegis_ipc.dll`** — a detached `pythonw.exe` (PID 4060) held the
   image mapped; the bridge rebuild required renaming the locked file (preserved as
   `aegis_ipc.dll.locked-mapped`). The daemon's brain-channel endpoint ownership records this PID.

## Remaining blockers (owner-gated)

- Phase 7 `release_signature`: owner-held production signing material (lab test chain is not a release signature).
- E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof: separate authorized windows.
- Phase 8 `soak_24h`: final exact-signed-candidate 24-hour window; not startable before Phase 7.

## Rollback

Host-level: restore `window1/deploy-bundle-*/backup/` over `C:\Program Files\AEGIS NIDS\runtime`
and `window1/backup-drivers/` over `C:\WINDOWS\System32\drivers\`, restart services/drivers.
Repository: revert this record and the evidence-index entries as one documentation transaction.
