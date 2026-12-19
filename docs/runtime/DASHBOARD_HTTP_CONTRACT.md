# Flask dashboard HTTP and command boundary

**Contract ID:** `CONTRACT-13`
**Status:** source-frozen boundary contract; not a browser or Windows security approval
**Source/build truth:** current repository source snapshot; refresh the source identity with the truth tooling
**Implementation:** `tools/aegisctl/web_dashboard/app.py`, `tools/aegisctl/web_dashboard/capabilities.py`, `tools/aegisctl/client.py`
**Route inventory:** [`../OPERATOR-SURFACE-MATRIX.md`](../OPERATOR-SURFACE-MATRIX.md)
**Related security finding:** [issue #65](https://github.com/Supertee003/NIDs_Windows/issues/65)

## Boundary and paths

The Flask app listens on `127.0.0.1` and returns route-specific HTML/JSON/SSE responses. The 21 registered routes are enumerated in the operator matrix. The app combines these data sources:

1. Protected control-pipe queries through `AegisClient` / `query_control`.
2. Selected command execution through `_run_cli`, which starts `sys.executable tools/aegisctl.py ...` with a fixed argv list, repository working directory, no shell, and a per-call timeout.
3. Local log/config projections read by the dashboard process. These are not authoritative daemon state unless the route explicitly joins them with a control-plane response.

The web dashboard is a presentation/control client. `aegisctl` and the Zig control protocol remain the command/runtime authority. `capabilities.py` publishes command and role metadata; route handlers still apply their own checks. The advertised capability list is not proof of browser authentication or a CSRF defense.

## Request and result behavior

- GET routes are projections, liveness/readiness views, or SSE. Unavailable sources must remain unavailable/unknown rather than being represented as healthy.
- POST `/api/policy/reload`, `/api/rules/reload`, and `/api/rules/mutate` dispatch selected `aegisctl` subprocesses. `_run_cli` returns `ok`, exit code, command label, bounded stdout/stderr; exceptions return an error object. `/api/rules/mutate` returns 200 only when the write and the following live `rules reload` both succeed; a written rule whose reload fails returns 409 with `ok: false`, `partial: true`, and `error: reload_failed`.
- POST `/api/sensor/bind` submits `sensor.bind` through `AegisClient` and reports the daemon result.
- `_admin_gate` checks whether the dashboard process token is elevated. Runtime requests sent through the pipe are subject to the daemon's active authorization rules. Process elevation is not browser-origin authentication.
- Every state-changing request is rejected unless it carries `X-Aegis-Console: 1`, has a same-origin `Origin` when supplied, has `Sec-Fetch-Site` equal to `same-origin` or `none` when supplied, and uses `application/json` for a body-bearing request. These are request-provenance guards, not user authentication.
- Read projections include a generation timestamp and preserve control-plane source/availability; missing or degraded control data is rendered as diagnostic/degraded rather than READY. Daemon-owned version, subsystem errors, queue/drop counters, and forensic integrity remain distinct fields and are not synthesized by the web layer.
- The CLI subprocess result is limited to the last 4,000 stdout and 2,000 stderr characters. A successful subprocess is only the command's return status; route-specific postconditions must be read from the runtime when they matter.

## Security and qualification limits

The request-provenance guard and route regression tests cover the Flask boundary at repository E2. The custom header is not authentication, the dashboard remains loopback-only, and no browser exploit or interactive browser workflow has been run. Windows DLL/driver/runtime qualification remains a Phase 6 E5 item; issue #65 remains open for browser proof rather than being silently promoted by Flask test-client coverage.
