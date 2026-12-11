> **SUPERSEDED 2026-11-19 — DO NOT READ AS CURRENT.** Written against build
> source `b955f91` / records `ef728b3`. Its four "open blockers" reflect that
> older baseline; at release tip `f7ee993`, issues #32/#33 are closed and the
> only open gate is the owner-run 24 h soak. Current truth:
> `analysis/current-head/CURRENT-STATUS-20261118.md` and `EVIDENCE_INDEX.json`.

# Truth and evidence reconciliation — 2026-11-18

## PATCH-IDs and flow contract

This record closes the records-only verification slice for `TRUTH-001` and `EVIDENCE-PATH-001` under the existing evidence flow `EVIDENCE-001` (record → verify → replay/compare → evidence). It does not claim that the whole product or release is closed.

### TRUTH-001

- **Target HEAD:** `ef728b3ae74ab9ab4dfc607181972c5bd310db1f` (records HEAD); build-source commit: `b955f919122fa60480f83cb5b5c1be10b557f0cd`.
- **Targets:** `AGENTS.md`, `AI_CONTEXT.md`, `EVIDENCE_INDEX.json`, `docs/BACKLOG-v1.1.md`, `analysis/current-head/FINAL-CLOSEOUT-STATUS-20261117.md`.
- **Old flow/status:** the repository header named stale source `2102a5e`; the index marked `RULE-LAYER-SCOPE-001` closed despite the E5b record's own limitations and lack of current-binary binding; the backlog counted G2 and Wi-Fi duplication as open; the latest closeout's PASS/“only soak” board was unqualified for newer source.
- **New flow/status:** header and context identify source `b955f91` and the fix branch; RULE-LAYER is open pending current-build E5 attribution; G2 and capture duplication are recorded as closed/retired; the backlog has two open items; the 2026-11-17 closeout is explicitly historical for current source.
- **Invariant:** historical evidence is preserved but is not silently promoted to a current-build guarantee. Current source and records HEAD are distinct under ADR-0008.
- **Contract / ABI / authority / runtime impact:** none. Records only; no binary, signed artifact, host service, driver, policy authority, or runtime behavior changed.
- **Test result:** `python tools/truth.py verify` — `TRUTH_VALID`; `python -m pytest tests/release/test_known_gap_status.py -q` — 6 passed; `git diff --check` — passed.
- **Windows result:** not applicable; no runtime or host operation was performed.
- **Evidence level:** E2 for the records/status test. This is not E5 release evidence.
- **Rollback:** restore the five target records to the target HEAD; do not rewrite v2.0.0 signed release files.
- **Remaining risk / blockers:** current-build RULE-LAYER E5 attribution is still unproven; QLOSS total-loss disposition still requires an owner decision; current release-signature and distribution gates remain separate. Soak is intentionally excluded from this audit.

### EVIDENCE-PATH-001

- **Target HEAD:** same records/source baseline as above.
- **Targets:** `EVIDENCE_INDEX.json`, `docs/BACKLOG-v1.1.md`.
- **Old flow/status:** the retained DLL-lock evidence listed `dist/aegis_ipc.dll`, a transient/untracked build output that is not present in a clean checkout, and the backlog still called the 2026-11-17 LNK1104 incident current.
- **New flow/status:** the evidence index points to the retained resolution report and test source; the backlog records the incident as historical and resolved after the stray `pythonw` holder was stopped.
- **Invariant:** retained evidence paths must exist; transient build outputs are not treated as committed evidence.
- **Contract / ABI / authority / runtime impact:** none. No build output or product code changed.
- **Test result:** `python -m pytest tests/security/test_evidence_index_integrity.py -q` — 8 passed.
- **Windows result:** test-path metadata only; no service stop/restart or host installation was performed in this slice.
- **Evidence level:** E2. The historical incident's original E5 record remains historical and is not regraded.
- **Rollback:** restore the index entry and backlog section to the target HEAD.
- **Remaining risk / blockers:** this closes only the stale artifact pointer and historical backlog wording; it does not address release signing, distribution, RULE-LAYER E5, or QLOSS.

## Open blockers

1. `RULE-LAYER-SCOPE-001`: bind a successful attribution run to the exact current executable and source before closure.
2. `GAP-QLOSS-ISOLATION-002`: obtain the product owner's choice on ingress filtering/aggregation, append batching, or a documented loss envelope.
3. Release/distribution prerequisites remain distinct from the non-soak source and evidence audit.
4. GitHub stop-the-line issue [#32](https://github.com/Supertee003/NIDs_Windows/issues/32) remains open until the complete current-source closeout and release board are reconciled.
