# KERNEL-MANIFEST-TRUTH-001 — Preserve Kernel Sensors in the Runtime Manifest

## Patch declaration

- **PATCH-ID:** KERNEL-MANIFEST-TRUTH-001
- **FLOW-ID:** WFP-TELEMETRY-001; WFP-STARTUP-CLEANUP-001; MINIFILTER-TEARDOWN-001; HOST-001
- **TARGET HEAD:** build source `5801f553a6cf5296848c8e1eb8d89c9d346733ad`; records HEAD at start `5801f553a6cf5296848c8e1eb8d89c9d346733ad`
- **TARGET FILES:** `tools/create_manifest.py`, `runtime_manifest.json`, MAP-006, current-head inventory/maps/docs, this report
- **TARGET SYMBOLS:** `AUTHORITY_MODULES`, runtime module role/status/golden-path classification
- **IN-SCOPE:** Make WFP/minifilter drivers and Zig telemetry readers durable members of generated runtime truth; prevent `rebuild_truth.py` from erasing their census entries.
- **OUT-OF-SCOPE:** Driver behavior, ABI/layout, host/driver operations, signing, E5 qualification, release, and soak.
- **CONTRACT IMPACT:** Generator output now keeps current WFP ring and minifilter host telemetry components explicit with their respective optional paths and status.
- **ABI IMPACT:** None.
- **AUTHORITY IMPACT:** No authority changed; optional sensor modules remain telemetry-only and outside the default Nose golden path.
- **STATE IMPACT:** Generated runtime manifest only; no runtime or host state.
- **TEST IMPACT:** MAP-006 checks generated entries; run `python tools/create_manifest.py` and focused MAP-006/detection-only tests.
- **EVIDENCE IMPACT:** Adds KERNEL-MANIFEST-TRUTH-001-E2 after source commit and truth rebaseline.

## Patch result

- **FINAL HEAD:** generator records commit `89db9d93002e98abe4d0b92354d68ce2b06fe68c`; build source remains `5801f553a6cf5296848c8e1eb8d89c9d346733ad`
- **FILES CHANGED:** generator, runtime manifest, test, completion records/maps/docs and this report. User-maintained soak/T20 files are excluded.
- **OLD FLOW → NEW FLOW:** `rebuild_truth.py` regenerated a manifest omitting WFP/minifilter drivers and readers → generator emits all four modules, with explicit optional/non-golden status and roles.
- **INVARIANT:** Regenerating truth cannot remove an inventoried kernel telemetry component or accidentally classify it as a default golden-path dependency.
- **BUILD RESULT:** Not run; this changes manifest generation, not product binaries.
- **TEST RESULT:** `python tools/create_manifest.py` succeeded; focused security/MAP-006 tests passed 24/24.
- **WINDOWS RESULT:** Not run; no host/driver action; E5 remains NOT_PROVEN.
- **EVIDENCE LEVEL:** E2 (generator execution plus source/map regression).
- **EVIDENCE ARTIFACTS:** This report; regenerated `runtime_manifest.json`; EVIDENCE_INDEX after rebaseline.
- **ROLLBACK:** Revert the generator and records patch; no runtime/host state to restore.
- **REMAINING RISK:** Generated manifest is not evidence of WDK build, package inclusion, driver signing or current Windows reachability. Those remain separately gated.
- **OPEN BLOCKERS:** #50 minifilter unload rundown/client-port API; WDK build/load qualification; Phase 1 census gate.
- **COMPLETION GATE:** Manifest regeneration preserves the kernel components at E2; Phase 1 remains OPEN.
