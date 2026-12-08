# README-CURRENT-TRUTH-001 — Current source and historical proof labels

- **PATCH-ID:** README-CURRENT-TRUTH-001
- **FLOW-ID:** DATA-001
- **TARGET HEAD:** `d59ee22ef2c4cc387f0e631652e1e193395da54c`
- **FINAL HEAD:** records-only rebaseline pending
- **TARGET FILES:** `README.md`, `EVIDENCE_INDEX.json`
- **TARGET SYMBOLS:** README release status, proof summary, qualification table and limitations
- **IN-SCOPE:** distinguish immutable v1.1 release, current repository source, deployed soak candidate, and historical E5/E6 evidence.
- **OUT-OF-SCOPE:** changing product behavior, release gates, historical evidence, or soak records.
- **CONTRACT / ABI / AUTHORITY / STATE IMPACT:** none. Documentation status claims only.
- **TEST IMPACT:** static source/status comparison only.
- **EVIDENCE IMPACT:** E1 documentation/source reconciliation.

## Result

README now identifies `d59ee22` as current repository build source, keeps the published v1.1 proof explicitly historical, binds the active soak to `a03cc3f`, marks `aa3b7b0` E5/E6 results historical, and describes current-source Windows and full detection-matrix qualification as NOT_PROVEN. The WFP startup cleanup and current-source Zig unit result are reflected without extending them into host proof.

- **ROLLBACK:** revert the records-only documentation commit.
- **REMAINING RISK:** README source consistency does not prove runtime behavior; Phase 1 and Windows qualification remain open.
- **OPEN BLOCKERS:** dashboard/operator Windows workflow, full dependency/failure/lifecycle census, driver reachability/lifecycle qualification, and current-source Windows E5.
- **COMPLETION GATE:** documentation reconciliation E1 PASS; Phase 1 remains OPEN.
