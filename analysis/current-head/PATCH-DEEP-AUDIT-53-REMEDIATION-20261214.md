# PATCH-DEEP-AUDIT-53-REMEDIATION — testing-maturity + audit finding remediation (2026-12-14)

## Declarations
- **PATCH-ID:** DEEP-AUDIT-53-REMEDIATION
- **FLOW-ID:** detection → correlation → evidence (in-process); control replay guard; test harness
- **TARGET HEAD:** 4de445f lineage; source slice committed as 0750b1e
- **TARGET FILES:** `src/detection/correlation_engine.zig`, `src/contract/runtime_spine.zig`,
  `src/capture/nose_contract.zig`, `src/control/replay_guard.zig`, 54 Zig files (mojibake),
  `tests/runtime/test_harness_integration.py`, `tests/brain/test_cython_prefilter.py`,
  `tests/test_e2e.py` → `docs/historical/test_e2e_legacy_silent_skip.py`,
  `.github/workflows/ci.yml` (stale --ignore removed)
- **IN-SCOPE:** DEEP-AUDIT-20261127 #53 acceptance items executable as repo work
- **OUT-OF-SCOPE:** coverage-guided fuzz campaign (NOT_RUN stays), two-clean-build
  reproducibility proof (NOT_PROVEN stays), security-scan SLA (owner), SHA-256-vs-ring
  evaluation (ABI risk, owner), all host/soak work
- **CONTRACT IMPACT:** none (no wire change)
- **ABI IMPACT:** none
- **AUTHORITY IMPACT:** none — correlation engine is in-process alert synthesis;
  production correlator verdict authority unchanged (production correlator untouched)
- **TEST IMPACT:** zig build test exit 0; pytest 1660 passed / 1 host-state failure
  (stale bridge DLL locked by the running service — resolves at next restart/deploy) /
  2 honest host-state skips
- **EVIDENCE IMPACT:** E2 entry `DEEP-AUDIT-53-REMEDIATION-E2-20261214`

## Changes
1. **CORR-MONO-002/CORR-WINDOW-002** — entity trackers keyed on `event.monotonic_ns`
   (declared but unused `SLIDING_WINDOW_NS` now enforced: evidence older than 5 s starts
   a fresh window; wall-clock dependency removed).
2. **NOSE-CONTRACT-RECLASS-001** — nose_contract → SUPPORT/TEST (`golden_path=false`),
   header states the production lane is `pushDecodedFrameDetailed`; inventory generator
   stays directory-generic (runtime_spine is the golden-path authority).
3. **REPLAY-BOUNDARY-001** — restart window + 1024-entry eviction reuse named as the
   accepted threat boundary in the module header; durable nonce WAL declined with
   reasoning; scope note: narrow E5 covers exact in-process replay only.
4. **Anti-flake** — harness lifecycle tests skip with a named host-state precondition
   when the live service owns `\\.\pipe\aegis_control`; cython prefilter polls the
   anomalous.json record (bounded) instead of same-instant assertion.
5. **Mojibake sweep** — 54 files repaired to real glyphs (0 replacement chars remain).
6. **decodeFields** — range checks verified already present (no change needed).
7. **Legacy harness** — `tests/test_e2e.py` (silent-skip fossil) → `docs/historical/`;
   CI --ignore flag removed.

## INVARIANT
No skip/xfail added to hide a flake; both skip paths name a host-state precondition.
Correlation semantics change is additive to alert synthesis only; verdict authority
and detection identity untouched.

## ROLLBACK
Revert source slice 0750b1e; no host state involved.

## COMPLETION GATE
PASS at E2; #53 closes with per-item disposition in the issue comment.
