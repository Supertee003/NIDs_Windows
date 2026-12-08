# PATCH-TRUTH-CONTEXT-001 — Truth metadata and historical-plan reconciliation

**PATCH-ID:** TRUTH-CONTEXT-001-20261208
**FLOW-ID:** current checkout -> truth regeneration -> operator/developer context
**TARGET HEAD:** records `c98705ebf60e2622d0ee4101b943336a8d688caa`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`
**TARGET FILES:** `tools/rebuild_truth.py`, `docs/PATH-TO-COMPLETE.md`, generated `AI_CONTEXT.md`, rebuild report, this evidence record.
**TARGET SYMBOLS:** `stamp_source`, `git_branch`, historical snapshot header.
**IN-SCOPE:** Make AI_CONTEXT branch/date accurately generated; label PATH-TO-COMPLETE claims as a historical a03cc3f closeout; point current project status to PROJECT-COMPLETION-PLAN and issue #49.
**OUT-OF-SCOPE:** Runtime/build source, active soak, evidence levels, release gates, owner-edited files.
**CONTRACT IMPACT:** Truth context metadata records the actual checkout branch and generation date. Historical closeout content remains readable but cannot be mistaken for current status.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** None.
**STATE IMPACT:** Records-only; build source must remain f42a536.
**TEST IMPACT:** `python tools/rebuild_truth.py`, `python tools/truth.py verify`, and generator metadata assertions.
**EVIDENCE IMPACT:** Rebuild report and updated current-facing historical labels.

## Completion record

**FINAL RECORDS TIP:** read `git rev-parse HEAD`; this records-only transaction does not move build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`.
**FILES CHANGED:** truth generator, AI_CONTEXT, PATH-TO-COMPLETE, PROJECT-COMPLETION-PLAN, evidence index, rebuild report, inventory/reference/runtime manifest and this record.
**OLD → NEW:** fixed branch/date text and ambiguous current-closeout claims → actual checkout metadata plus explicit historical-source labeling and canonical current plan pointer.
**INVARIANT:** truth maps stamp the actual build source; historical host/release claims remain historical; no release gate, evidence level, soak or authority was promoted.
**BUILD RESULT:** no product build invoked; records-only tooling change.
**TEST RESULT:** `python -m py_compile tools/rebuild_truth.py` PASS; `python tools/rebuild_truth.py` PASS on repeated run; `python tools/truth.py verify` PASS (`TRUTH_VALID`).
**WINDOWS RESULT:** local Windows scripts only; no runtime/host action.
**EVIDENCE LEVEL:** E1 documentation/tooling verification.
**EVIDENCE ARTIFACTS:** this record, `PHASE_0_TRUTH_REBUILD_REPORT.json`, `EVIDENCE_INDEX.json`.
**ROLLBACK:** revert this records-only commit; the prior historical claims remain archived but must not be presented as current.
**REMAINING RISK:** Phase 1 component and dashboard census is still OPEN; truth verifier checks source stamps/ancestry/clean source paths, not semantic correctness of every document.
**OPEN BLOCKERS:** issue #49 awaits owner close; #58 remains open; release remains NOT SHIPPABLE and soak remains the final stage.
**COMPLETION GATE:** documentation conflict reconciled and truth verifier PASS; Phase 1 project gate is NOT yet passed.
