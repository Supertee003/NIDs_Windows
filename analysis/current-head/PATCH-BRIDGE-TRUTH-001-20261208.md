# PATCH-BRIDGE-TRUTH-001 — Bridge reachability and role reconciliation

**PATCH-ID:** BRIDGE-TRUTH-001  
**FLOW-ID:** OPTIONAL-BRIDGE-EVENTS-001  
**TARGET HEAD:** records `8da0b6777e7cf4473b2a880f794391d264b20f8c`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`  
**TARGET FILES:** `docs/STRUCTURE.md`, `tools/create_manifest.py`, `runtime_manifest.json`, `tests/security/test_map006_runtime_truth.py`, truth inventory/reference artifacts  
**TARGET SYMBOLS:** `daemon.start → bridge_init.initAll → initCppBridge`; `cpp_adapter` test import; C++ firewall compatibility exports  
**IN-SCOPE:** Resolve stale documentation and manifest coverage for Bridge roles.  
**OUT-OF-SCOPE:** Runtime/build source, native ABI, host install, driver/service, active soak, enforcement behavior.

## Contract impact

No ABI or wire contract changed. The runtime manifest now records optional IPC event/DEFCON sidecar reachability and separates the adapter framework as support/test-only.

## ABI / authority / state impact

- ABI impact: none.
- Authority impact: none. `aegis_bridge_block_ip` and `aegis_bridge_unblock_ip` return `-2`; the Zig loader does not resolve or call these exports. No host-effect path is declared.
- State impact: none.
- Test impact: added MAP-006 source/manifest regression assertions.
- Evidence impact: E2 focused test proof plus truth verification; no Windows runtime or deployment claim.

## Flow change

**Old:** `docs/STRUCTURE.md` called all of `bridge/` old/selftest-only, omitted it from the canonical build table and `runtime_manifest.json`; SYSTEM_MAP/build truth independently listed the bridge DLLs.  
**New:** `src/daemon.zig → bridge_init.initAll → optional aegis_ipc.dll → detection event/DEFCON sidecar`; adapter framework and standalone harness are support/selftest artifacts. Firewall mutation exports are fail-closed compatibility stubs.

## Invariant

Documentation and generated module inventory distinguish production-reachable optional integration from support-only adapters and do not imply host-effect authority.

## Verification

- Static reachability inspection: daemon calls `bridge_init.initAll`; loader probes optional DLL and reports graceful absence.
- `python -m pytest tests/security/test_map006_runtime_truth.py -q`: **8 passed**.
- `python tools/truth.py verify`: **TRUTH_VALID**, source/build tree clean at `f42a536`.
- Windows result: **NOT RUN**; no E5 claim.
- Evidence level: **E2** (focused manifest/source regression only).

## Rollback

Revert this records/tooling transaction as a unit. No runtime binary or host state was changed.

## Remaining risk / blockers

The optional DLL is production-reachable by source, but current-head Windows packaging/loading behavior is not proven. Bridge ABI integration and the host qualification gate remain open; broader component census is still Phase 1 and OPEN. Final soak remains last.

## Completion gate

PASS for this records-only truth reconciliation; project Phase 1 remains OPEN.
