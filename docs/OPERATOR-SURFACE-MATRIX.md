# Operator Surface Matrix

**Scope:** current source/build truth `8396bf01c312378a717000d891c989d40b4594ef`. The route inventory below was checked against `tools/aegisctl/web_dashboard/app.py` at this source. This is a source-mapped census, not Windows E5 qualification. The product scope is detection-only; no surface can authorize host effects.

| Surface / view | User-visible data or action | API / command path | Runtime edge and authority | Freshness / failure behavior |
|---|---|---|---|---|
| `aegisctl status`, `health`, `diagnose`, `readiness` | Service, worker, component and readiness state | `tools/aegisctl.py` → `CONTROL-001` read commands | Authenticated Windows control pipe → Zig handlers; read-only | Point-in-time response; unavailable pipe is an explicit error/degraded result |
| `aegisctl snapshot`, terminal `dashboard` | Combined health, components, counters, rules and evidence summary | `snapshot` / dashboard renderer in `tools/aegisctl.py` | Snapshot composes control-pipe reads; terminal dashboard is presentation-only | One-shot dashboard uses deep component probes; watch mode uses shallow polling; unavailable fields degrade to unknown |
| Native egui dashboard | Health snapshot, DEFCON source, components, evidence/forensic status, sensor binding | Background `python tools/aegisctl.py snapshot`; sensor actions invoke `sensor list --json` / `sensor bind`; log tail is separate | `aegis_dashboard/src/main.rs` → CLI/control read path; explicit sensor bind is an operator mutation through CLI authorization | Snapshot at most every 30 s; log feed refreshes separately; older/missing fields render placeholders |
| Flask web console: snapshot/status/components/incidents/evidence/integrity/kernel/session | Read-only runtime and evidence views | Loopback Flask routes such as `/api/snapshot`, `/api/status`, `/api/components`, `/api/incidents`, `/api/evidence`, `/api/integrity`, `/api/kernel`, `/api/session` | `tools/aegisctl/web_dashboard/app.py` delegates to registered `aegisctl` capabilities and runtime control reads; binds to `127.0.0.1` | Request-time reads; route/capability failures are returned as errors, unavailable state is not proof of healthy state |
| Flask console: rules/policy/sensor controls | Reload, rule mutation, policy reload, sensor bind | POST `/api/rules/mutate`, `/api/rules/reload`, `/api/policy/reload`, `/api/sensor/bind` | See [`runtime/DASHBOARD_HTTP_CONTRACT.md`](runtime/DASHBOARD_HTTP_CONTRACT.md): reload/rule operations use fixed-argv `aegisctl` subprocesses; sensor bind uses `AegisClient` directly; runtime authorization remains with Zig. Elevated-process checks do not authenticate browser origin. CSRF candidate is open in issue #65; no prevention/host-effect action is authorized | Subprocess exit/result is not a universal postcondition; verify runtime state where relevant. Rejected/unauthorized requests remain failures |
| Mouth DEFCON TUI | Core DEFCON, labeled log-derived fallback, own health status | `system.health` query on `\\.\pipe\aegis_control`; Mouth serves `\\.\pipe\aegis-mouth-health` | Optional Rust operator presenter; core query is read-only; no policy or enforcement authority | Bounded query (1,000 ms / 256 KiB); fallback only when labeled as log-derived; health dependency reports `UNREACHABLE` on failed probe |
| Policy authoring UI/CLI (TypeScript) | Draft, compile, simulate and export policy bytes | `ts_policy` pure authoring/compiler flow | Offline artifact authoring; no direct runtime mutation or host effect | Exported artifact must be separately validated/loaded by Zig path; authoring success does not mean active runtime policy |


## Flask endpoint census

All 20 registered route handlers in `tools/aegisctl/web_dashboard/app.py` at source `8396bf0` are listed here (AST inventory cross-check, 2026-12-09). GET routes are projections or liveness/readiness checks. POST routes change local operator or runtime state and must remain capability/role gated. The web app binds to loopback; endpoint presence does not prove Windows authentication, browser security, or runtime integration.

| Method | Route | Purpose | Authority / outcome |
|---|---|---|---|
| GET | `/` | Dashboard shell | Read-only presentation |
| GET | `/api/snapshot` | Combined operator snapshot | Read-only; unavailable data must remain unknown/degraded |
| GET | `/api/status` | Runtime status | Read-only control-plane projection |
| GET | `/api/components` | Component state | Read-only; probe failures returned as unavailable |
| GET | `/api/sensor` | Sensor binding and source state | Read-only |
| POST | `/api/sensor/bind` | Bind selected sensor (`api_sensor_bind`) | Mutating operator action; role/capability gated; elevated POST CSRF candidate #65 |
| GET | `/api/capabilities` | Advertised actions and roles | Read-only capability projection |
| GET | `/api/session` | Session/role projection | Read-only; not an authentication proof |
| GET | `/api/kernel` | Kernel sensor and record view | Read-only evidence projection |
| GET | `/api/incidents` | Incident view | Read-only |
| GET | `/api/receipt` | Enforcement/evidence receipt view | Read-only; only verified receipt states may be presented as confirmed |
| GET | `/api/evidence` | Event/evidence records | Read-only; bounded projection |
| GET | `/api/integrity` | Forensic integrity view | Read-only; reports verification outcome |
| POST | `/api/rules/mutate` | Add/update/delete rule operation (`api_rules_mutate`) | Mutating; role/capability gated; elevated POST CSRF candidate #65; subject to detection-only scope |
| POST | `/api/rules/reload` | Reload active rules (`api_rules_reload`) | Mutating runtime operation; role/capability gated; elevated POST CSRF candidate #65 |
| POST | `/api/policy/reload` | Reload policy evidence configuration (`api_policy_reload`) | Mutating runtime operation; role/capability gated; elevated POST CSRF candidate #65; no host effects |
| GET | `/rules` | Rule configuration view | Read-only |
| GET | `/stream` | Event stream | Read-only stream; client disconnect/stream failure is not evidence of health |
| GET | `/health` | Web process liveness | Liveness only; does not imply daemon readiness |
| GET | `/health/check` | Dependency health | Reports dependency availability; failure is not healthy |

## Census limits and open proof

This matrix maps the implemented entrypoints and command edges visible in source. It does not assert that every UI state has been exercised on Windows, that optional DLLs load on the target host, or that the dashboard workflow is qualified. Census gaps are tracked in [`PHASE-1-CLOSEOUT.md`](PHASE-1-CLOSEOUT.md); Windows runtime and workflow qualification belongs to Phase 6 and remains NOT_PROVEN. The dashboard must describe detection/evidence state as such; any historical “block” wording is not evidence of a production host effect.
