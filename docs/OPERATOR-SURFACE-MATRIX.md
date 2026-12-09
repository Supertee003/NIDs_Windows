# Operator Surface Matrix

**Scope:** current source/build truth `b3a08d0afd62a89420ddc828e2f7091a63265627`. The route inventory below was checked against `tools/aegisctl/web_dashboard/app.py` at this source. This is a source-mapped census, not Windows E5 qualification. The product scope is detection-only; no surface can authorize host effects.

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

All 20 registered route handlers in `tools/aegisctl/web_dashboard/app.py` at source `d775b4f` are listed here (AST inventory cross-check, 2026-12-09). GET routes are projections or liveness/readiness checks. POST routes change local operator or runtime state and must remain capability/role gated. The web app binds to loopback; endpoint presence does not prove Windows authentication, browser security, or runtime integration.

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

## Screen-to-workflow disposition (Phase 1 census)

The table records current source capability, not a promise that every optional surface will implement every workflow. `Not present` is an explicit census disposition; Phase 5 decides and implements the in-scope operator experience. Native UI paths refer to `aegis_dashboard/src/main.rs`; web paths refer to the route census above. CLI commands use `tools/aegisctl.py` unless stated otherwise.

| Workflow | CLI / terminal dashboard | Native dashboard | Flask web console | Mouth | TypeScript policy authoring |
|---|---|---|---|---|---|
| Install, upgrade, rollback, uninstall | No install/upgrade workflow in CLI; `start`, `stop`, `restart` are runtime/service controls only | Not present | Not present | Not present | Not present |
| Preflight and readiness | `readiness`, `diagnose`, `status`; report is a point-in-time check, not install qualification | Snapshot projects runtime/worker readiness; no install actions | `/api/snapshot`, `/api/status`, `/health/check`; liveness is not daemon readiness | `system.health` read-only query; failed query is `UNREACHABLE` | Not present |
| Component status | `components`, `status` | Snapshot projects component and worker states; unknown fields remain unknown | `/api/components`, `/api/snapshot` | Core health only; no per-component view | Not present |
| Capture/source selection | `sensor list`, authorized `sensor bind` | Adapter list/bind control through CLI; request/result message | `/api/sensor`, POST `/api/sensor/bind`; elevated POST candidate #65 | Not present | Not present |
| Rules and policy | `rules list/show/validate/reload/mutations`; `policy list/show/verify/validate/reload` within detection-only scope | Shows loaded-rule count/rule summary; no source-mapped policy authoring or mutation action | `/rules`, `/api/snapshot`, rule mutation/reload and policy reload routes; elevated POST candidate #65 | Not present | Draft/compile/simulate/export offline; export is not proof of active runtime policy |
| Alerts and incidents | `alerts`, `events`, `incidents list/top/show`; terminal dashboard is a projection | Latest evidence feed and aggregate counters; not a full incident-management workflow | Snapshot, `/api/incidents`, `/stream`; no separate incident mutation | Bounded log-derived alert/DEFCON presentation, explicitly diagnostic fallback | Not present |
| Forensic search, verify, export | `forensic search/show/verify/export`, `forensics list/verify/replay` | Snapshot exposes forensic integrity status and latest evidence only; search/export not present | `/api/evidence` bounded tail and `/api/integrity`; search/export actions not present | Not present | Not present |
| Configuration validation | `rules validate`, `policy validate/verify`; no general installer/configuration wizard | Not present | No general configuration validation route | Not present | Policy-specific typecheck/compile/simulate only |
| Logs and troubleshooting | `diagnose`, `queue`, `metrics`, `bridge`, `brain`, `readiness`; no general log-tail command | Separate bounded runtime-log tail plus snapshot; feed failure is surfaced separately | Health endpoints and event stream; no general log-tail endpoint | Tails runtime log with a source label; fallback is not daemon truth | Not present |

## State, freshness, and error disposition

- CLI and Flask results are request-time point-in-time responses unless a route explicitly projects a bounded/cache-backed view. Callers must preserve unavailable/error as unknown or degraded, never as healthy.
- Native dashboard polls its control snapshot at up to 30-second intervals, refreshes sensor state separately, and tails the log independently. Its source includes placeholders/default structs; the UI census does not prove a user can distinguish every loading, stale, permission-denied, or empty state. Phase 5 owns those UX decisions; Phase 6 owns Windows workflow evidence.
- Mouth labels daemon health versus log-derived fallback and reports an unreachable dependency on failed query. It is not a replacement for component status, forensic search, or control.
- The Flask page exposes route APIs. Browser security remains NOT_PROVEN under #65; advertised role/capability metadata is not browser authentication.
- TypeScript authoring remains an offline authoring/simulation surface. It does not show or mutate the active runtime policy.
- Keyboard/accessibility review and end-to-end workflow behavior have not been proven. They are Phase 5/6 work, not implied by this source census.

## Request protection (`CSRF-ORIGIN-001`, issue #65)

- Every state-changing Flask route now passes a `before_request` guard: it must carry `X-Aegis-Console: 1`, must not present a foreign `Origin`, must not present `Sec-Fetch-Site` other than `same-origin`/`none`, and must send `application/json` when it carries a body. The four console mutation calls send the marker.
- Proven at request level: a POST without the marker returns 403 `console_header_required`; with it the request reaches the daemon, which applies its own role check.
- The marker is a cross-site defence, not an authentication factor. No browser was driven and no cross-origin exploit was demonstrated, so the browser workflow proof stays with Phase 6.

## Windows verification gaps

Every row above is a source census of the current tree at build source `d775b4f`. None of it is Windows proof:

- Flask routes were exercised only through the Flask test client and loopback HTTP; no browser, no elevated browser session and no accessibility run.
- The native egui dashboard was not built or driven on Windows for this census; its state handling is read from source only.
- Mouth, Bridge and the native adapters were not launched or observed for this census; their live lifecycle belongs to Phase 6.
- `aegisctl` commands were catalogued from source; only the ones cited in other evidence records were executed on this host.
- Windows qualification for every row remains NOT_PROVEN and is owned by Phase 6. Nothing in this matrix closes a phase gate.
