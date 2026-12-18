# RB-026 — Phase 6 residual qualification window (E5-18/E5-19/E5-21 + file-sink)

## Objective

Close the Phase 6 residuals that are NOT_PROVEN at the current candidate
(after the E5-01..E5-17 window executed 2026-12-11 at the bc213cc-era
source): **E5-18** rollback re-execution, **E5-19** uninstall/cleanup, and
**E5-21** browser proof, plus a live file-sink rotation sanity check.
Run this only inside an owner-authorized host window on the exact signed
candidate (see RB-024 for the release-window frame); never on a host whose
soak window is being measured. Each item ends with evidence artifacts —
an item without artifacts is NOT_PROVEN, however it felt.

## Steps

### E5-18 — Rollback re-execution

1. Record the installed state: `python tools/host_preflight.py --json <ev>/preflight-before-rollback.json` (expect PASS + no `secret_*` warnings after RB-025 provisioning).
2. Deploy the previous signed bundle (the retained `release/` candidate) with the canonical deploy path and reboot if the boot task requires it.
3. Re-run preflight with `--expect-from-deploy <deploy.json>` for the rolled-back bundle; expect PASS with all four bindings matching the *rolled-back* bytes.
4. Redeploy the current candidate and re-run preflight again (both directions proven, not just downgrade).

### E5-19 — Uninstall / cleanup

1. Run the registered uninstaller ` <install>\uninstall.exe` (NSIS-generated; it refuses to delete shared services when invoked from a duplicate runtime — that guard firing is a PASS for the guard, recorded as such).
2. Verify: `AegisNids`/`AegisWfp`/`AegisMinifilter` services gone or stopped per the uninstaller's contract, boot task removed, program directory contents as documented, user data preserved per installer design (configs/logs retention is intentional — list what remains).
3. Reinstall the candidate and re-run preflight to PASS (uninstall must not brick reinstall).

### E5-21 — Browser proof

1. Start the loopback web dashboard (`python tools/aegisctl/web_dashboard/app.py`) against the running daemon.
2. In a real browser: load the main pages, trigger one read-only and one
   privileged-guarded action through the UI, and confirm the daemon-side
   role enforcement (403/denied projection for unelevated callers) and the
   CSRF origin check behave as coded (CONTRACT-13).
3. Capture: dashboard URL/screens visited, console errors (must be none
   blocking), and the daemon audit lines for the UI-driven commands.

### File-sink rotation sanity (bounded)

Rotation is fixed at 100 MB × 7 files in `src/forensic/forensic_log.zig`
(E2-pinned by forensics tests). Live sanity here is bounded on purpose:
confirm `logs/aegis_core.ndjson` exists at the absolute evidence path,
grows under canary detections, and tails correctly in `aegisctl`/dashboard.
Forcing a full 100 MB rotation live is a lab action (sustained canary loop)
— record it as a separate extended step if the owner wants it; do not claim
it from the bounded check.

## Verification

Per item, the evidence directory holds: preflight JSON(s) with
`verdict: PASS` and binding hashes for the bundle actually installed,
service/task state listings before/after, and for E5-21 the visited-screen
list plus audit lines. Any item missing its artifacts stays NOT_PROVEN in
the phase ledger — update `docs/gates/PHASE-GATES-20261209.md` addendum and
`EVIDENCE_INDEX.json` in the same records commit.

## Rollback

If any step fails mid-window: stop, keep the host in the last known-good
installed state (reinstall the current candidate from the signed bundle and
re-run preflight), and record the failure honestly — a latched FAIL with
evidence is a valid E5 outcome; a silent skip is not. Uninstall accidents
are recovered by reinstall from the signed candidate, never by hand-copying
binaries into `Program Files`.
