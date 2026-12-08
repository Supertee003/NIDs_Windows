# COMPONENT-LIFECYCLE-CENSUS-001 — E1

**Date:** 2026-12-09
**Records HEAD before this records-only transaction:** `f00eaf8586d6529ab7b97af1ae94326f54fbb6ce`
**Build source:** `8396bf01c312378a717000d891c989d40b4594ef`
**Level:** E1 — static source inspection only.

## Scope and method

Inspected the source ownership and visible startup/failure/cleanup paths for all 15 components in `SYSTEM_MAP.json`, using the component entrypoints and lifecycle owners listed in [`COMPONENT-LIFECYCLE-CENSUS.md`](../../docs/runtime/COMPONENT-LIFECYCLE-CENSUS.md). Cross-checked declared system/flow/contract roles against `SYSTEM_MAP.json`, `FLOW_MAP.json`, and `CONTRACT_MAP.json`.

## Result

The census names the lifecycle owner, source symbols, visible startup/failure behavior, cleanup path and current proof limit for each component. It distinguishes the daemon-owned Nose child from optional standalone processes, one-shot authoring/CLI tools, support-only Shield, and kernel drivers. It records three detached/background thread paths where join/cancel behavior is not established by this static review (standalone Bridge health thread, Mouth health server, native-dashboard command workers). These are unknowns for follow-up, not claims of a demonstrated race or leak.

The Zig daemon is the only reviewed production owner with an explicit signal-and-join path for its worker set. No current-source Windows qualification is established by this artifact. Component/edge cross-reference closure remains open under P1-COMP-01, P1-EDGE-02, and P1-LIFE-07; Phase 1 remains OPEN.

## Files reviewed

- `SYSTEM_MAP.json`
- `FLOW_MAP.json`
- `CONTRACT_MAP.json`
- `src/daemon.zig`
- `src/platform/win32_service.zig`
- `src/capture/nose_supervisor.zig`
- `src/policy/pep_bindings.zig`
- `src/windows/etw_realtime.zig`
- `src/windows/fim.zig`
- `src/windows/registry_monitor.zig`
- `src/pipeline/telemetry_threads.zig`
- `src/core/bridge_init.zig`
- `bridge/aegis_bridge_main.cpp`
- `brain/windows_brain.py`
- `go/aggregator/console_main.go`
- `aegis_dashboard/src/main.rs`
- `tools/aegisctl/web_dashboard/app.py`
- `mouth/windows_sec_monitor.rs`
- `drivers/wfp_callout/aegis_wfp.c`
- `drivers/minifilter/aegis_minifilter.c`
- `drivers/minifilter/aegis_minifilter_comm.c`

## Limitation

No tests, executable, host service, driver, Windows workflow, or soak were run. This evidence must not be promoted above E1. Windows lifecycle and build qualification remain NOT_PROVEN for the components explicitly marked in the census.
