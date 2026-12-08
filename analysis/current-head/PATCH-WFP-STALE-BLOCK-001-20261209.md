# WFP-STALE-BLOCK-001 — Remove Persisted Block Filters at Startup

## Patch declaration

- **PATCH-ID:** WFP-STALE-BLOCK-001
- **FLOW-ID:** DATA-001 (Rust PEP / host-effect guard); HOST-001 (WFP telemetry/readiness boundary)
- **TARGET HEAD:** build source `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83`; records HEAD `9560e95cdfceea86317b32d24036e2703cad73ab`
- **TARGET FILES:** `drivers/wfp_callout/aegis_wfp.c`, `tests/security/test_detection_only_gate.py`, machine truth maps/status/docs and evidence records during rebaseline, this report
- **TARGET SYMBOLS:** `AegisWfpRecoverProofFilter` (renamed `AegisWfpDiscardStaleProofFilter`), `AegisWfpPrepareProofProvider`
- **IN-SCOPE:** Prevent provider-owned persistent WFP block filters from surviving restart or being adopted as active state in the detection-only product.
- **OUT-OF-SCOPE:** New block installation, changes to PEP/IOCTL ABI, touching host/service/driver/binaries, signing, E5 qualification, and soak operations.
- **CONTRACT IMPACT:** Startup now deletes provider-owned block filters whether BFE left them enabled or disabled; cleanup failure aborts provider preparation through the existing fail-closed path.
- **ABI IMPACT:** None.
- **AUTHORITY IMPACT:** Removes stale host blocking state; grants no new blocking authority. New block IOCTL remains refused.
- **STATE IMPACT:** WFP provider state is cleared of persisted block filters when the driver starts; no host state was changed by this repository patch.
- **TEST IMPACT:** Add source regression pinning startup cleanup and absence of recovery-table adoption.
- **EVIDENCE IMPACT:** E2 static source regression only; E5 driver execution remains NOT_PROVEN.

## Patch result

- **FINAL HEAD:** build source `5801f553a6cf5296848c8e1eb8d89c9d346733ad`; current records baseline `89db9d93002e98abe4d0b92354d68ce2b06fe68c`
- **FILES CHANGED:** WFP driver source, security regression, this report, `SYSTEM_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `FLOW_MAP.json`, `runtime_manifest.json`, `build_truth.json`, component/lifecycle/operator source-of-truth docs, and E2 evidence after rebaseline. User-maintained soak/T20 files are excluded.
- **OLD FLOW → NEW FLOW:** Startup re-adopted enabled provider-owned block filters → startup deletes every provider-owned block filter, failing provider preparation if deletion fails.
- **INVARIANT:** No persisted WFP block filter is recovered as active host state in detection-only operation.
- **BUILD RESULT:** WDK/MSBuild toolchain was not found in this workspace; driver compile not performed.
- **TEST RESULT:** `python -m pytest tests/security/test_detection_only_gate.py tests/security/test_map006_runtime_truth.py -q` — 24 passed; `python scripts/doc_checker.py` — 23 checks, 0 FAIL, 0 WARN.
- **WINDOWS RESULT:** Not run; no driver load/unload, host or live WFP change was performed.
- **EVIDENCE LEVEL:** E2 (static regression only).
- **EVIDENCE ARTIFACTS:** This report; MAP-006/detection-only regression output; current-head evidence index entry after rebaseline.
- **ROLLBACK:** Revert this patch; no host state was changed. If a future deployment already ran startup cleanup, re-adding removed stale filters is not an appropriate rollback because those filters violate the current detection-only scope.
- **REMAINING RISK:** WDK compilation and actual BFE enumeration/deletion semantics require later isolated Windows driver qualification. The minifilter unload race and client-port close mismatch remain open STOP-THE-LINE work under #50.
- **OPEN BLOCKERS:** Issue #50 minifilter lifecycle/API findings; issue #47 remains open until every disposition is evidenced; current-source E5 and signed-driver qualification remain NOT_PROVEN.
- **COMPLETION GATE:** E2 source slice passes after current-source rebaseline; Phase 1 is not closed and no later phase is authorized by this patch.

## Source observations

Before this patch, `AegisWfpPrepareProofProvider()` called `AegisWfpRecoverProofFilter()`, which placed enabled provider-owned block filters into `g_ProofEntries`. The product decision and WFP IOCTL handler refuse new block requests, but a persistent block can remain in BFE after a crash. The new callback deletes such filters regardless of the BFE disabled flag and returns any deletion error so startup fails closed.
