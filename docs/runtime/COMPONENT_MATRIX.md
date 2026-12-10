# Runtime Component Matrix

**Current source/build truth:** `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86` (ADR-0008).
**Authority:** `SYSTEM_MAP.json`, `FLOW_MAP.json`, `CONTRACT_MAP.json`, `AUTHORITY_MAP.json`. This document is a human-readable view of those maps. The previous version described a different runtime and included retired components and host-effect claims; it is HISTORICAL, superseded, and must not be used as a launch or release runbook.

The canonical production runtime is the Zig daemon. Product policy is detection-only / observe-only; no component can authorize a host effect in this product. Runtime state and optional operator surfaces must not be described as proof of Windows host effects. “Not proven” below means no current-source host qualification is claimed.

## Current component census

| Component | Plane / tier | Role and runtime edge | Entrypoint / artifact | Build or launch | Contract / qualification |
|---|---|---|---|---|---|
| `zig_core` | B / 1 | Production detection runtime; admits events, detects/correlates, observes policy, writes forensics and serves control requests | `src/main.zig` → `zig-out/bin/aegis_nids.exe` | `zig build` | `CONTRACT-01`, `03`, `04`; canonical runtime spine; current full Windows E5 NOT_PROVEN |
| `go_nose` | A / 2 | Optional packet acquisition; emits canonical event frames over the named pipe to Zig | `nose/main.go` → `nose/aegis-nose.exe` | `cd nose && go build -o aegis-nose.exe .` | `CONTRACT-01`; length-prefixed named pipe, no TCP fallback |
| `cpp_native` | A / 2 | User-mode Windows native telemetry/adapters (WFP DLL boundary, ETW, FIM); no production WFP enforcement route | `src/windows/aegis_wfp.c` → C DLL outputs per build manifest | `cmake -B build && cmake --build build` | C ABI; host/driver qualification is not established by a build |
| `wfp_kernel_driver` | A / 2 | Optional WFP kernel telemetry; deletes persistent provider-owned block filters during startup; no block request accepted | `drivers/wfp_callout/aegis_wfp.c` → `build/x64/wfp/aegis_wfp.sys` | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wdk_build_production.ps1` | `CONTRACT-09`; source cleanup E2 only; Windows load/unload/signing NOT_PROVEN |
| `minifilter_driver` | A / 2 | Optional file/process telemetry producer using a kernel ring and Filter Manager port | `drivers/minifilter/aegis_minifilter.c` → `build/x64/minifilter/aegis_minifilter.sys` | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wdk_build_production.ps1` | `CONTRACT-10`; client-port API fixed at E2; current host lifecycle NOT_PROVEN |
| `rust_pep` | D / 3 | Detection-only PEP evaluation and federation TLS; does not authorize host effects | `rust-src/lib.rs` → `target/release/aegis_pep.dll` | `cargo build --release` | `CONTRACT-02`; default prevention gate is closed |
| `brain` | C / 2 | Optional threat analysis; may return advisory sensor events only when explicitly enabled | `brain/windows_brain.py` | `python brain/windows_brain.py` | `BRAIN-002`, `CONTRACT-11` v2; optional UDP offer and opt-in admin-only pipe return; explicit `v` with strict refusal and shared vectors (E2); no direct policy command |
| `cpp_bridge` | A / 2 | Optional Bridge Event v2 advisory queue; not the canonical event bus | `bridge/aegis_bridge_main.cpp` → optional bridge artifacts | `cmake -B bridge/build bridge && cmake --build bridge/build` | `CONTRACT-06`; separate 76-byte ABI; support adapters are not production authority |
| `shield` | D / 3 | Optional DLL load/probe provider; current production flow does not consume its screen verdict | `shield/src/lib.rs` → support DLL | `cd shield && cargo build --release` | `CONTRACT-07`; `shield_loaded` is availability only; `payload_screening=false` |
| `ts_policy` | E / 2 | Policy authoring, simulation and compilation; exported policy artifact is not proof of active runtime policy | `ts_policy/src/index.ts` | `cd ts_policy && npm run typecheck && npm run test:all` | `CONTRACT-05`; offline/advisory authoring; runtime artifact consumption must be evidenced separately |
| `aegisctl` | E / 4 | Canonical CLI and terminal dashboard; reads runtime truth and submits authorized operator commands | `tools/aegisctl.py` (interpreted) | `python tools/aegisctl.py --help` | `CONTRACT-04`; read/operate/privileged roles enforced by active Zig protocol |
| `web_dashboard` | E / 4 | Optional loopback Flask console; presents `aegisctl` and runtime projections | `tools/aegisctl/web_dashboard/app.py` | `python -m tools.aegisctl.web_dashboard.app` | Local `127.0.0.1` UI; capability-gated commands; no independent policy or host-effect authority |
| `dashboard` | E / 2 | Optional native egui operator UI; obtains snapshots through `aegisctl`, reads the log feed separately | `aegis_dashboard/src/main.rs` | `cd aegis_dashboard && cargo build --release` | Snapshot is polled on a background cadence; UI workflow and Windows host qualification remain open |
| `mouth` | E / 4 | Optional DEFCON presenter; core health is authoritative, log-derived DEFCON is labeled fallback; serves its own local health probe | `mouth/windows_sec_monitor.rs` → `dist/windows_sec_monitor.exe` | `cd mouth && cargo build --release` | `CONTRACT-04` + `CONTRACT-08`; read-only, no policy or host-effect authority |
| `aggregator` | E / 2 | Optional local NDJSON aggregation/session-correlation sidecar, outside the production golden path | `go/aggregator/main.go` → support executable | `cd go/aggregator && go build -o aegis-aggregator.exe .` | Read-only loopback REST; internal retention only; unauthenticated purge route retired |

## Declared flow edges

These are the edges explicitly declared in `FLOW_MAP.json`; they do not imply Windows integration qualification.

| Flow | Declared path | Status |
|---|---|---|
| `DATA-001` | Nose → Zig validation/event pipeline → Rust PEP evidence evaluation → Zig receipt/forensics; optional Brain advisory edge is separately gated | Production detection-only |
| `CONTROL-001` | `aegisctl` → authenticated v2 control pipe → Zig authorization/handler/audit | Active protocol; command-specific authorization |
| `BRAIN-002` | Zig optional inspection offer → Brain advisory finding → opt-in sensor-pipe return → normal Zig event path | Optional advisory; not a direct policy decision |
| `BRIDGE-OPTIONAL-001` | Zig optional loader → C++ Bridge advisory queue → optional Brain consumer | Optional; not canonical event identity or policy authority |
| `SHIELD-OPTIONAL-001` | Zig startup load/probe → Shield provider | Load-only; verdict not consumed in production |
| `MOUTH-HEALTH-001` | Mouth → read-only `system.health`; Mouth serves local health response and labeled log fallback | Optional operator observability |
| `WFP-TELEMETRY-001` | WFP driver ring → Rust read-only adapter → Zig decode/arbitration/EventQueue | Explicit kernel-primary/split opt-in; host qualification NOT_PROVEN |
| `WFP-STARTUP-CLEANUP-001` | WFP DriverEntry → owned provider enumeration → stale block-filter deletion | Source E2 PASS; no driver load or host change performed |
| `MINIFILTER-TEARDOWN-001` | Callback ring writes → Filter Manager client/server port close → callback unregister/drain → ring free | Client-port API fix and source order E2; Windows lifecycle NOT_PROVEN |

The native and web dashboards are presentation clients whose screen-to-command/API-to-runtime links are listed in [`OPERATOR-SURFACE-MATRIX.md`](../OPERATOR-SURFACE-MATRIX.md). The Phase 1 census items are closed in [`PHASE-1-CLOSEOUT.md`](../PHASE-1-CLOSEOUT.md) (P1 rows PASS, residual Windows proof owned by Phase 6). Windows runtime qualification is assigned to Phase 6 and stays NOT_PROVEN here until its own evidence exists. Phase 1 gate: PASS (see [`PHASE-GATES-20261209.md`](../gates/PHASE-GATES-20261209.md)).

## Not current runtime components

## Retired components (kept visible so nobody re-launches them)

| Component | Plane / tier | Role and runtime edge | Entrypoint / artifact | Build or launch | Contract / qualification |
|---|---|---|---|---|---|
| `notifier` | — | RETIRED (EVT-152): email/webhook herald. No managed runner, no service, no manifest entry; the script refuses to be started as one. Kept in the tree only so the decision stays explicit and a future revival must bring secrets plus lab proof | `scripts/aegis_notifier.py` | Do not launch; see the script header | RETIRED (EVT-152); pinned by `tests/tools/test_notifier_retired.py` |

No external alert delivery is wired in this build: alerts and incidents are persisted and shown to the operator (CLI, console, Mouth log projection) and are never pushed to a third-party mail or webhook transport.

The current-head Phase 1 census closeout is recorded in [`PHASE-1-CLOSEOUT-20261210.md`](../../analysis/current-head/PHASE-1-CLOSEOUT-20261210.md), and the Phase 2 integrity/privacy closeout is recorded in [`PHASE-2-CLOSEOUT-20261210.md`](../../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md); these prove census and source-level forensic boundaries only, not Windows E5 or file-sink rotation. Historical supervisor tables referred to mandatory Bridge, Brain IPS, notifier, standalone metrics, old core health pipes, and driver-backed block actions. Those statements do not describe this build. Use the machine maps and current completion plan for present behavior; retain old reports only as historical evidence tied to their recorded source commit.
