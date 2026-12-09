# PHASE-BOUNDARY-001 — E1

**Date:** 2026-12-09
**Records HEAD before patch:** `f427807c56cecb667dabd6e17e1838dbc63e3be5`
**Build source:** `8396bf01c312378a717000d891c989d40b4594ef`
**Evidence:** E1, static documentation/source-of-truth review.

## Finding

Closed issue #63 corrected the older FOR/FFI/VER/REL numbering conflict but left a distinct ambiguity: the canonical plan contains Phase 0 (active-candidate protection) and Phase 9 (post-release readiness), while the handoff table listed only Phases 1–8 and AGENTS.md said Phase 8 was always last. The required order for release completion and the post-release operations phase could therefore be misread.

## Disposition

Updated `AGENTS.md`, `docs/AI-START-HERE.md`, and `docs/PROJECT-COMPLETION-PLAN.md` to state consistently:

- Phase 0 protects the already-running candidate and does not block repository-only work.
- Phases 1–7 prepare and qualify the release.
- Phase 8 is the final soak and release gate close.
- Phase 9 follows release completion and is post-release operations, outside the release-completion gate.
- Implementation phases remain predecessor-gated.

No source/build, runtime, host, driver, release threshold, soak, or owner-maintained soak/T20 file changed. This closes only the documentation ambiguity; it does not close any project phase or release gate.

## Verification

Static text review and `git diff --check`; truth-map regeneration/verification and documentation validators are recorded for the patch transaction. No tests, host actions, or soak were run.
