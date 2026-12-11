# Phase 7 (REL) — release signature and current-source package — 2026-12-11

**PATCH-ID:** `PHASE-7-RELEASE-SIGNATURE-001`
**FLOW-ID:** `RELEASE-SIGN-GATE-001`
**Build source:** `bc213cce3a7a033585d4d52ead690e4c8847673b`
**Records HEAD at signing:** `b41bb45f27e81d9f818d2145de9eb63db43fa633` (then record commits on top)

## What was executed

1. Assembled the current-source release bundle with the canonical packager:
   `scripts/package_release.ps1` →
   `release/aegis-nids-windows-6.0.0-20261211_180251/` (+ `.zip`).
   Packager's own signature gate verified both kernel drivers (Valid, lab
   test chain) before including them; `scripts/verify_release.ps1` →
   **VERIFICATION PASSED** (10 artifacts hash-verified against manifest.json).
2. Wrote `SHA256SUMS` (16 entries) and signed it with the owner's Ed25519 key
   found on this host (`.keys/aegis-release.ed25519`, untracked):
   `python tools/sign_release.py --sign --dir <tree> --key-file .keys/aegis-release.ed25519`
   → `signatures.json`, digest `D6674C49EBE95D89C82E6B5B7B126FE07932E809F61ED3FD14EA4C6BD7F7D1A4`,
   public key `txigrGWzVRf/zJ3OGdrctW2eBqqy18LOJv6dY5keJ6o=` (matches
   `OWNER_PUBLIC_KEY` in `tools/installer.py`), then `--verify` → **PASS**.
3. Added `commit: bc213cc…` to `signatures.json` so `final_audit.py` can bind
   the tree to the current runtime commit.
4. `AEGIS_RELEASE_TRUSTED_PUBLIC_KEY=txigrGWzVRf/… python tools/final_audit.py --check`
   → **5/6 gates PASS**:
   - truth_artifacts PASS (TRUTH_VALID + SUMMARY_VALID)
   - component_audit PASS (74/74, prod failures 0)
   - **release_signature PASS** (owner-delegated signing, same delegation
     precedent as 2026-11-28 AEGIS-003)
   - **clean_host_e5 PASS** (preflight bound to deployed bc213cc bundle)
   - evidence_debt PASS
   - **soak_24h OPEN [time]** — see below.

## Soak window armed (Phase 8 — last gate)

`admin-evidence/e5-soak-20261211/`:
- `soak.baseline.json` anchored `2026-12-11T18:54:04` (zero counters),
  `soak-start.json` names the exact candidate identity (deploy record +
  runtime/driver SHA-256s + signed tree digest).
- Scheduled task `AegisSoakMonitor_20261211` (SYSTEM, every 20 min) runs the
  canonical `tools/soak_window_monitor.ps1`; it closes itself:
  PASS → `soak-24h-final.json` at ≥ 24.0 h (≈ 2026-12-12 18:54),
  FAIL → `failure-<stamp>.json` + latch. Budgets: 0 lost rows, 0 shed.
- Prior monitors (`…20261209`, `…20261209b`, `AegisSoakFinalize_20261206`)
  were deleted first so exactly one monitor writes verdicts.

## Status semantics

- The board moves from 2/6 to **5/6 PASS**. `soak_24h` can only close on its
  own 24-hour evidence; no threshold, budget or rule was changed.
- `release` stays **NOT SHIPPABLE** until that final verdict is written.
- Owner production EV signing is NOT this signature: this is the owner-
  delegated ed25519 release-signature gate (same instrument as 128c7f5).
- E5-18 rollback re-execution, E5-19 uninstall/cleanup and E5-21 browser
  proof (issue #65) remain NOT_PROVEN and are recorded as such.

## Rollback

Delete the bundle's `signatures.json` (gate reopens), delete task
`AegisSoakMonitor_20261211`, and revert the records commits. Raw evidence
under `admin-evidence/` is gitignored and may be removed independently.
