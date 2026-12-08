# MINIFILTER-PORT-001 — Close the Client Port with the Filter Manager API

## Patch declaration

- **PATCH-ID:** MINIFILTER-PORT-001
- **FLOW-ID:** MINIFILTER-TEARDOWN-001; HOST-001
- **TARGET HEAD:** build source `5801f553a6cf5296848c8e1eb8d89c9d346733ad`; records HEAD at start `5b5442278886de6617c02264cc917f29cc1320c4`
- **TARGET FILES:** `drivers/minifilter/aegis_minifilter_comm.c`, `tools/create_manifest.py`, MAP-006, current truth maps and operator/kernel lifecycle docs, this report
- **TARGET SYMBOLS:** `AegisFilterDisconnectNotify`, `AegisFilterDisconnect`, minifilter runtime-manifest role, MAP-006 teardown checks
- **IN-SCOPE:** Close the Filter Manager client port with its designated API; keep server-port cleanup separate; pin teardown ordering and API contract in evidence/maps.
- **OUT-OF-SCOPE:** ABI/wire layout, event schema, driver installation/load, service/host mutation, signing, E5 qualification, release, and soak.
- **CONTRACT IMPACT:** DisconnectNotify now closes `g_ClientPort` with `FltCloseClientPort(g_FilterHandle, &g_ClientPort)`. `FltCloseCommunicationPort` remains only for the server port. Process callback removal precedes filter unregister and ring destruction.
- **ABI IMPACT:** None.
- **AUTHORITY IMPACT:** None; minifilter remains an optional file/process telemetry source only.
- **STATE IMPACT:** Correctly releases the kernel client-port handle on user disconnect and Filter Manager unload notification. No host state changed in this patch.
- **TEST IMPACT:** MAP-006 pins the client API, distinct server API and unload sequence. Runtime manifest generator carries the corrected current lifecycle status.
- **EVIDENCE IMPACT:** Adds MINIFILTER-PORT-001-E2 after rebaseline; no Windows E5 claim.

## Patch result

- **FINAL HEAD:** pending source commit; build source will advance because `drivers/minifilter/aegis_minifilter_comm.c` is a source path.
- **FILES CHANGED:** minifilter communication source, manifest generator, test, maps/evidence, component matrix, kernel lifecycle page, project plan and this report. User-maintained soak/T20 files are excluded.
- **OLD FLOW → NEW FLOW:** DisconnectNotify discarded the client-port pointer without closing it, and unload attempted `FltCloseCommunicationPort(g_ClientPort)` → DisconnectNotify calls `FltCloseClientPort`; unload closes only the server port before unregister.
- **INVARIANT:** Every client endpoint created by ConnectNotify is closed through Filter Manager's client-port API; the server handle is closed through its server-port API.
- **BUILD RESULT:** WDK/MSBuild is unavailable in the workspace; driver compilation not performed.
- **TEST RESULT:** `python -m pytest tests/security/test_map006_runtime_truth.py tests/security/test_detection_only_gate.py -q` — 25 passed.
- **WINDOWS RESULT:** Not run. Current-source driver load/unload and host behavior remain NOT_PROVEN.
- **EVIDENCE LEVEL:** E2 (static source/API-contract regression).
- **EVIDENCE ARTIFACTS:** This report; MAP-006 output; evidence-index entry after rebaseline.
- **ROLLBACK:** Revert the patch; no host state changed.
- **REMAINING RISK:** WDK compilation and Windows lifecycle qualification remain required. No current E5 is claimed.
- **OPEN BLOCKERS:** #50 Windows kernel lifecycle/signing qualification; broader Phase 1 exit gate. The old UAF claim is re-evaluated against documented callback-removal/unregister semantics, not promoted as host-tested.
- **COMPLETION GATE:** Client-port API source slice passes at E2; Phase 1 and kernel E5 remain OPEN.

## API basis

Microsoft documents that `PsSetCreateProcessNotifyRoutineEx(..., TRUE)` waits for in-flight process callbacks; `FltCloseClientPort` is the client endpoint API and is normally called from DisconnectNotify; `FltUnregisterFilter` unregisters callbacks and tears down instances. The code removes the process callback, unregisters the filter, then frees the ring. This is source/API-contract reasoning, not execution on Windows.

- [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex)
- [FltCloseClientPort](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltcloseclientport)
- [Unregistering the Minifilter](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/unregistering-the-minifilter)
