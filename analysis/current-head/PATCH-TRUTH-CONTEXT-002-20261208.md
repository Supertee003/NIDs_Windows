# PATCH-TRUTH-CONTEXT-002 — Onboarding and owner-card scope alignment

**PATCH-ID:** TRUTH-CONTEXT-002-20261208
**FLOW-ID:** owner authorization -> onboarding -> current repo plan / active soak guardrails
**TARGET HEAD:** records `2d2ae8fb3cda09366761df992de65657cda74fe6`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`
**TARGET FILES:** `docs/START-HERE.md`, `docs/OWNER-ACTIONS.md`, this patch record.
**TARGET SYMBOLS:** current artifact/source labels, development plan pointers, agent action scope.
**IN-SCOPE:** Distinguish active deployed soak artifact (`a03cc3f`) from current repository build source (`f42a536`); point to current completion plan; reflect user's explicit repository-development authorization while preserving host/soak restrictions.
**OUT-OF-SCOPE:** Change to soak, release gates, owner evidence, product source, or the user's recorded active-window facts.
**CONTRACT IMPACT:** Onboarding names the proper plan for current development and the proper source for active soak.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** No product authority changes; records the already granted project-development authorization and retains runtime no-touch constraints.
**STATE IMPACT:** Documentation only.
**TEST IMPACT:** doc checker and targeted doc truth tests; `truth.py verify`.
**EVIDENCE IMPACT:** Evidence index records documentation verification; no higher E-level claim.

## Completion record

**FINAL RECORDS TIP:** read current `git rev-parse HEAD`; build source remains `f42a5365c83bf2540fb0e1f661a67619585e5a45`.
**FILES CHANGED:** `docs/START-HERE.md`, `docs/OWNER-ACTIONS.md`, `EVIDENCE_INDEX.json`, this record.
**OLD → NEW:** a03cc3f described as the only development source and read-only agent scope → clear separation of active deployed soak candidate from repository source and previously granted development authorization.
**INVARIANT:** active soak bundle and host no-touch restrictions are unchanged; #47/#50/#51/#53 remain scoped stop-line items; no gate/evidence/authority promotion.
**BUILD RESULT:** no product build; records-only documentation patch.
**TEST RESULT:** `python -m pytest -q tests/docs/test_doc_truth_labels.py` PASS (15); `python scripts/doc_checker.py` PASS (0 FAIL / 0 WARN / 23); `python tools/truth.py verify` PASS (`TRUTH_VALID`).
**WINDOWS RESULT:** no host/runtime actions.
**EVIDENCE LEVEL:** E1 documentation validation only.
**EVIDENCE ARTIFACTS:** this record and `EVIDENCE_INDEX.json`.
**ROLLBACK:** revert this records-only commit; project authorization remains in the conversation and canonical plan.
**REMAINING RISK:** overall component census and Phase 1 gate remain open; owner card's external historical subsections remain explicitly preserved.
**OPEN BLOCKERS:** broader issue #49 and issue #58 remain open; release remains NOT SHIPPABLE.
**COMPLETION GATE:** onboarding scope conflict resolved; truth/doc checks PASS; Phase 1 census is not passed.
