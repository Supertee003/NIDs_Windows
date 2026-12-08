# Runtime Component Matrix

**Current source/build truth:** `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83` (ADR-0008).
**Authority:** `SYSTEM_MAP.json`, `FLOW_MAP.json`, `CONTRACT_MAP.json`, `AUTHORITY_MAP.json`. This document is a human-readable view of those maps. The previous version described a different runtime and included retired components and host-effect claims; it is superseded and must not be used as a launch or release runbook.

The canonical production runtime is the Zig daemon. Product policy is detection-only / observe-only; no component can authorize a host effect in this product. Runtime state and optional operator surfaces must not be described as proof of Windows host effects. “Not proven” below means no current-source host qualification is claimed.

## Current component census

| Component | Plane / tier | Role and runtime edge | Entrypoint / artifact | Build or launch | Contract / qualification |
|---|---|---|---|---|---|
| `zig_core` | B / 1 | Production detection runtime; admits events, detects/correlates, observes policy, writes forensics and serves control requests | `src/main.zig` → `zig-out/bin/aegis_nids.exe` | `zig build` | `CONTRACT-01`, `03`, `04`; canonical runtime spine; current full Windows E5 NOT_PROVEN |
| `go_nose` | A / 2 | Optional packet acquisition; emits canonical event frames over the named pipe to Zig | `nose/main.go` → `nose/aegis-nose.exe` | `cd nose && go build -o aegis-nose.exe .` | `CONTRACT-01`; length-prefixed named pipe, no TCP fallback |
| `cpp_native` | A / 2 | Windows native telemetry/adapters (WFP boundary, ETW, FIM); no production WFP enforcement route | `src/windows/aegis_wfp.c` → C DLL outputs per build manifest | `cmake -B build && cmake --build build` | C ABI; host/driver qualification is not established by a build |
| `rust_pep` | D / 3 | Detection-only PEP evaluation and federation TLS; does not authorize host effects | `rust-src/lib.rs` → `target/release/aegis_pep.dll` | `cargo build --release` | `CONTRACT-02`; default prevention gate is closed |
| `brain` | C / 2 | Optional threat analysis; may return advisory sensor events only when explicitly enabled | `brain/windows_brain.py` | `python brain/windows_brain.py` | `BRAIN-002`; optional UDP offer and opt-in admin-only pipe return; no direct policy command |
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

The native and web dashboards are presentation clients whose screen-to-command/API-to-runtime links are listed in [`OPERATOR-SURFACE-MATRIX.md`](../OPERATOR-SURFACE-MATRIX.md). The source map still lacks a complete per-component lifecycle/failure graph, complete driver/adapter reachability proof, and current Windows workflow qualification. Phase 1 remains OPEN until those gaps are reconciled and evidenced.

## Not current runtime components

Historical supervisor tables referred to mandatory Bridge, Brain IPS, notifier, standalone metrics, old core health pipes, and driver-backed block actions. Those statements do not describe this build. Use the machine maps and current completion plan for present behavior; retain old reports only as historical evidence tied to their recorded source commit.
