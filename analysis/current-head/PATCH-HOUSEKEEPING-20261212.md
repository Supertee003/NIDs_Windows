# Repository housekeeping: root cleanup, community files, truth re-stamp — 2026-12-11

**PATCH-ID:** `HISTDOCS-ROOT-MOVE-001` + `OSS-READINESS-001`
**Build source:** `bc213cce3a7a033585d4d52ead690e4c8847673b` (unchanged — none of
the moved/edited paths are in `SOURCE_PATHS`; tools/ doc work is records-level)

## What was done

1. **Root cleanup (HISTDOCS-ROOT-MOVE-001).** The nine root-level
   `AEGIS_*.md` handoff/audit files moved to `docs/historical/` (the
   2026-09-18 development handoff root copy is a distinct addendum and moved
   as `AEGIS_DEVELOPMENT_HANDOFF_ADDENDUM_2026-09-27.md`; the
   stabilization-plan root copy carried the P6-DOC-TRUTH banner and replaced
   the banner-less historical copy). `Invoke-AegisDeepAudit.ps1` moved to
   `tools/`. `PHASE_0_TRUTH_REBUILD_REPORT.json` moved to
   `analysis/current-head/` and `tools/rebuild_truth.py` now writes it
   there. `docs/history/INDEX.md` rewritten as the move record (its own
   "a later patch may move them" condition is now discharged: maps, tests
   and pointers updated together).
2. **Truth re-stamp.** `docs/runtime/COMPONENT_MATRIX.md`,
   `docs/SCOPE.md`, `docs/AI-START-HERE.md` carried the retired
   `86b4d2a…` stamp (red CI pin); now `bc213cc…`. For the same reason
   `release/release-status.json` `current_build_source`,
   `current_build_source_note` and
   `repository_worktree_disposition.build_source` moved to `bc213cc…`
   with the note rewritten to the current 5/6 board facts — gate verdicts
   unchanged (release stays NOT SHIPPABLE, soak_24h OPEN).
3. **Digest manifest re-record.** Native helper DLLs were rebuilt and
   staged locally (user-mode helpers into `build/Release`/`zig-out/bin`
   only — nothing loaded, no service touched, soak untouched);
   `build_manifest.json` re-recorded at source bc213cc:
   `release_engineering.py --verify` → 715/715 digests OK.
4. **Evidence pointers.** The three EVIDENCE_INDEX artifact lists citing
   the root `PHASE_0_TRUTH_REBUILD_REPORT.json` now cite the new path.
5. **OSS readiness (OSS-READINESS-001).** `CODE_OF_CONDUCT.md`
   (Contributor Covenant 2.1) and `.github/ISSUE_TEMPLATE/`
   (bug report, feature request, config with private security-routing
   note) added; GitHub community profile was missing these.

## Verification

- `python tools/truth.py verify` → TRUTH_VALID (source bc213cc)
- `python tools/release_engineering.py --verify` → 715/715 OK
- `pytest tests/release/` → 241 passed (after local helper rebuild;
  the 7 installer-template failures were stale staged helpers, env-only)
- `pytest tests/docs/ tests/runtime/test_component_matrix.py
  tests/security/test_evidence_index_integrity.py` → passed
- CI on GitHub green on the prior commit; this commit re-runs the same gates

## Impact

No contract/ABI/authority/state change; no source/build path in
`SOURCE_PATHS` modified; no host or soak interaction.
