# Cross-component reachability census — E1

**Build source:** 8396bf01c312378a717000d891c989d40b4594ef  
**Method:** Static coverage/path audit of SYSTEM_MAP.json, FLOW_MAP.json, and CONTRACT_MAP.json. Checked declared flow layer files against the checkout and contract references against primary plus supplementary contracts.  
**Evidence level:** E1 only; not runtime integration, build, or Windows qualification.

**Result:** 15/15 components appear in mapped flows; 17 unique directed cross-component pairs; all flow layer source paths exist; all referenced contract IDs resolve; adjacent cross-component layers carry at least one contract reference. Audit exceptions: 0.

## Directed component edges

| Producer → consumer | Flow(s) | Source layer names | Files | Contract references | Reachability disposition |
|---|---|---|---|---|---|
| aegisctl → zig_core | CONTROL-001, DASHBOARD-NATIVE-001, DASHBOARD-NATIVE-SENSOR-001, DASHBOARD-WEB-001 | Operator Command → Control Protocol Transport; Canonical CLI composes read-only snapshot → Zig control read responses; Canonical CLI delegates bind → Runtime authorization and bind postcondition; Route-specific CLI dispatch and role metadata → Runtime authorization and result | src/control/handler_registry.zig; src/platform/win32_pipe.zig; tools/aegisctl.py | CONTRACT-04, CONTRACT-13 | CONTROL-001: source declared; no runtime status asserted; DASHBOARD-NATIVE-001: OPTIONAL_READ_ONLY_PRESENTATION; DASHBOARD-NATIVE-SENSOR-001: AUTHORIZED_OPERATOR_MUTATION_NO_HOST_EFFECT; DASHBOARD-WEB-001: OPTIONAL_LOCAL_OPERATOR_CONSOLE |
| brain → zig_core | BRAIN-002, DATA-001 | Optional Brain Inspection → NDJSON Evidence Projection; Opt-In Finding Return → Brain Provenance Event Admission | brain/windows_brain.py; src/core/nids_capture.zig; src/pipeline/event_processor.zig | CONTRACT-11 | BRAIN-002: OPTIONAL_ADVISORY_NOT_A_DIRECT_POLICY_DECISION; DATA-001: PRODUCTION_DETECTION_ONLY |
| cpp_bridge → brain | BRIDGE-OPTIONAL-001 | Optional C++ queue admission → Optional Python/Cython producer and consumer | brain/cython/bridge_ipc.pyx; bridge/aegis_ipc.cpp | CONTRACT-06 | BRIDGE-OPTIONAL-001: OPTIONAL_ADVISORY_NOT_CANONICAL |
| cpp_native → zig_core | FFI-002 | Native Processing → Adapter Response | src/windows/etw_native.c; src/windows/etw_realtime.zig | CONTRACT-12 | FFI-002: SOURCE_ABI_DECLARED; C_BUILD_AND_WINDOWS_NOT_PROVEN |
| dashboard → aegisctl | DASHBOARD-NATIVE-001, DASHBOARD-NATIVE-SENSOR-001 | Native dashboard requests snapshot → Canonical CLI composes read-only snapshot; Operator selects adapter → Canonical CLI delegates bind | aegis_dashboard/src/main.rs; tools/aegisctl.py | CONTRACT-04 | DASHBOARD-NATIVE-001: OPTIONAL_READ_ONLY_PRESENTATION; DASHBOARD-NATIVE-SENSOR-001: AUTHORIZED_OPERATOR_MUTATION_NO_HOST_EFFECT |
| go_nose → zig_core | DATA-001, FFI-003 | Length-Prefixed Named-Pipe Transport → Flow Table; Go Nose Frame Writer → Zig Frame Validation and Queue Admission | nose/pipe_writer.go; src/capture/flow_table.zig; src/capture/nose_pipe_reader.zig | CONTRACT-01 | DATA-001: PRODUCTION_DETECTION_ONLY; FFI-003: source declared; no runtime status asserted |
| minifilter_driver → zig_core | HOST-001, MINIFILTER-TEARDOWN-001 | Kernel event collection → Ring read and canonical conversion; Unregister and free ring → Read and queue admitted rows | drivers/minifilter/aegis_minifilter.c; src/capture/minifilter_reader.zig | CONTRACT-10 | HOST-001: PRODUCTION_EVIDENCE_ONLY; MINIFILTER-TEARDOWN-001: PORT_API_FIXED_E2; WINDOWS_NOT_PROVEN |
| rust_pep → zig_core | DATA-001, FFI-001, WFP-TELEMETRY-001 | Conditional Rust PEP Guard → Receipt-Aware Action Dispatch; Rust Authorization → PEP Response; Sole-owner read-only device adapter → Decode and submit telemetry | rust-src/lib.rs; src/capture/wfp_telemetry.zig; src/policy/action_dispatcher.zig; src/policy/pep_bindings.zig | CONTRACT-01, CONTRACT-02, CONTRACT-09 | DATA-001: PRODUCTION_DETECTION_ONLY; FFI-001: source declared; no runtime status asserted; WFP-TELEMETRY-001: OPT_IN_KERNEL_PRIMARY_OR_SPLIT; HOST_QUALIFICATION_NOT_PROVEN |
| ts_policy → zig_core | POLICY-IR-OPTIONAL-001 | Compile and export Policy IR → Operator places optional config artifact | src/daemon.zig; ts_policy/src/exporter.ts | CONTRACT-05 | POLICY-IR-OPTIONAL-001: OPTIONAL_MIRROR_AND_READ_ONLY_SIMULATION_NOT_PRODUCTION_POLICY_SOURCE |
| web_dashboard → aegisctl | DASHBOARD-WEB-001 | Loopback UI/API request → Route-specific CLI dispatch and role metadata | tools/aegisctl.py; tools/aegisctl/web_dashboard/app.py | CONTRACT-13 | DASHBOARD-WEB-001: OPTIONAL_LOCAL_OPERATOR_CONSOLE |
| wfp_kernel_driver → rust_pep | WFP-TELEMETRY-001 | Kernel WFP capture and ring write → Sole-owner read-only device adapter | drivers/wfp_callout/aegis_wfp.c; rust-src/lib.rs | CONTRACT-09 | WFP-TELEMETRY-001: OPT_IN_KERNEL_PRIMARY_OR_SPLIT; HOST_QUALIFICATION_NOT_PROVEN |
| zig_core → brain | BRAIN-002, DATA-001 | Optional SIEM Projection → Optional Brain Inspection; Optional Detection Offer → Python Brain Inspection | brain/windows_brain.py; src/forensic/siem_forwarder.zig; src/pipeline/event_processor.zig | CONTRACT-11 | BRAIN-002: OPTIONAL_ADVISORY_NOT_A_DIRECT_POLICY_DECISION; DATA-001: PRODUCTION_DETECTION_ONLY |
| zig_core → cpp_bridge | BRIDGE-OPTIONAL-001 | Optional runtime projection → Optional C++ queue admission | bridge/aegis_ipc.cpp; src/core/nids_analyze.zig | CONTRACT-06 | BRIDGE-OPTIONAL-001: OPTIONAL_ADVISORY_NOT_CANONICAL |
| zig_core → cpp_native | FFI-002 | Adapter Call → Native Processing | src/windows/etw_native.c; src/windows/etw_realtime.zig | CONTRACT-12 | FFI-002: SOURCE_ABI_DECLARED; C_BUILD_AND_WINDOWS_NOT_PROVEN |
| zig_core → dashboard | DASHBOARD-NATIVE-001 | Zig control read responses → Independent evidence-log tail | aegis_dashboard/src/main.rs; src/control/handler_registry.zig | CONTRACT-04 | DASHBOARD-NATIVE-001: OPTIONAL_READ_ONLY_PRESENTATION |
| zig_core → rust_pep | DATA-001, FFI-001 | Policy Observation → Conditional Rust PEP Guard; PEP Request → Rust Authorization | rust-src/lib.rs; src/pipeline/event_processor.zig; src/policy/pep_bindings.zig | CONTRACT-02 | DATA-001: PRODUCTION_DETECTION_ONLY; FFI-001: source declared; no runtime status asserted |
| zig_core → shield | SHIELD-OPTIONAL-001 | Optional provider load/probe → Declared screening API, not production-invoked | shield/src/lib.rs; src/daemon.zig | CONTRACT-07 | SHIELD-OPTIONAL-001: LOAD_ONLY_NOT_RUNTIME_CONSUMED |

## Explicit limits and residual owners

- Per-component build commands and artifact classifications are in docs/runtime/COMPONENT_MATRIX.md; optional/interpreted/support-only components are not treated as production executables.
- A flow layer file and named step establish a source path only. They do not prove the file was compiled into, loaded by, or reached in a running Windows build. Source-to-binary/runtime reachability proof belongs to Phase 6.
- Windows DLL/driver/service reachability, signatures, callbacks, reconnect/error outcomes, and cross-process behavior remain NOT_PROVEN; Phase 6 owns those proofs.
- ABI/schema compatibility and shared-vector work belongs to Phase 3. Brain CONTRACT-11 remains unversioned and is assigned there.
- No tests, builds, host/driver action, or soak were run.

## Mechanical audit exceptions

- None in component coverage, source-path existence, contract-reference resolution, or adjacent cross-edge contract coverage.

## Gate disposition

This closes only the static source-path and contract-reference census for the declared FLOW_MAP graph. Exact function-symbol review, dashboard workflow completeness, operator security classification, lifecycle acceptance, and Phase 1 as a whole remain open. P1-EDGE-02 and Phase 1 stay OPEN until remaining ledger items have evidence and explicit dispositions.
