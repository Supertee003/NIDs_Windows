# PATCH-DASHBOARD-AUTHORITY-001 — Operator UI authority truth

**PATCH-ID:** DASHBOARD-AUTHORITY-001-20261208
**FLOW-ID:** operator UI -> session role gate -> CLI/control daemon -> detection-only evidence
**TARGET HEAD:** records `308f0fed1ddaa5f555eee1c69bb755d347a66e33`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`
**TARGET FILES:** `AGENTS.md`, `tools/aegisctl/web_dashboard/app.py`, `tools/aegisctl/web_dashboard/capabilities.py`, `tests/tools/test_web_dashboard.py`, patch evidence and refreshed truth artifacts.
**TARGET SYMBOLS:** module description, dashboard subtitle/footer, policy status surface, capability labels, authority regression test.
**IN-SCOPE:** Remove claims that PEP authorizes privileged actions; accurately distinguish read views from role-gated administrative operations; state host effects are unavailable and PEP is detection/evidence-only; align AGENTS build-source pin with the machine maps while explicitly preserving a03cc3f as the active soak artifact.
**OUT-OF-SCOPE:** PEP authority, backend permissions, host effects, controls protocol, soak, release gates, other dashboards.
**CONTRACT IMPACT:** UI copy matches `AUTHORITY_MAP.json`; browser read projections and privileged admin endpoints are described separately.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** Documentation/UI only; no authority added or removed.
**STATE IMPACT:** No runtime/host state changes.
**TEST IMPACT:** Regression tests for rendered dashboard authority copy and current AGENTS-to-map source pin; run focused web dashboard/authority suites and docs/truth checks.
**EVIDENCE IMPACT:** E2 focused test proof; refresh machine maps/evidence index under ADR-0008.

## Completion record

**FINAL RECORDS TIP:** read `git rev-parse HEAD`; build source remains `f42a5365c83bf2540fb0e1f661a67619585e5a45`.
**FILES CHANGED:** `AGENTS.md`, dashboard UI/capability registry, focused regression test, EVIDENCE_INDEX, regenerated inventory/reference and rebuild report, this record.
**OLD → NEW:** privileged dashboard operations described as staying behind PEP → operator role/daemon authorization described separately; PEP explicitly detection/evidence-only. Repo source `f42a536` is explicitly distinguished from active soak artifact `a03cc3f`.
**INVARIANT:** no host-effect authority, ABI, protocol, soak, runtime or release-gate changes.
**BUILD RESULT:** no product build required; UI is interpreted Python and records/docs are non-build inputs.
**TEST RESULT:** `pytest tests/tools/test_web_dashboard.py tests/release/test_runtime_authority_labels.py` PASS, 49/49; `python scripts/doc_checker.py` PASS, 0 FAIL/0 WARN/23; `python tools/truth.py verify` PASS (`TRUTH_VALID`). The first combined run exposed the stale AGENTS pin; it was corrected and the complete combined run passed.
**WINDOWS RESULT:** tests ran locally on Windows; no installed service, driver, or soak operations.
**EVIDENCE LEVEL:** E2 focused regression tests; no E3+ claim.
**EVIDENCE ARTIFACTS:** this record, EVIDENCE_INDEX entry `DASHBOARD-AUTHORITY-001-E2-20261208`, test sources.
**ROLLBACK:** revert the records-only commit; the source pin and UI wording return to old claims and regression test will fail.
**REMAINING RISK:** broader dashboard screen-to-command census remains open; issue #47 contains older unresolved P0 findings.
**OPEN BLOCKERS:** project Phase 1 census; other findings in issue #47; release remains NOT SHIPPABLE and final soak stays last.
**COMPLETION GATE:** dashboard authority wording and source pin reconciled; focused tests/docs/truth pass.
