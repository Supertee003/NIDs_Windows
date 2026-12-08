# Flask dashboard HTTP and command boundary

**Contract ID:** `CONTRACT-13`
**Status:** observed, unfrozen boundary contract; not a browser security approval
**Source/build truth:** `8396bf01c312378a717000d891c989d40b4594ef`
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
- POST `/api/policy/reload`, `/api/rules/reload`, and `/api/rules/mutate` dispatch selected `aegisctl` subprocesses. `_run_cli` returns `ok`, exit code, command label, bounded stdout/stderr; exceptions return an error object.
- POST `/api/sensor/bind` submits `sensor.bind` through `AegisClient` and reports the daemon result.
- `_admin_gate` checks whether the dashboard process token is elevated. Runtime requests sent through the pipe are subject to the daemon's active authorization rules. Process elevation is not browser-origin authentication.
- The CLI subprocess result is limited to the last 4,000 stdout and 2,000 stderr characters. A successful subprocess is only the command's return status; route-specific postconditions must be read from the runtime when they matter.

## Security limitation

Static review found no Origin/Referer validation, CSRF token, `Sec-Fetch-Site` guard, or strict JSON content-type guard on all state-changing POST routes. In particular, policy/rule reload routes execute without parsing a request body. This is an open CSRF candidate, not a proven exploit. See issue #65 and the E1 source review. No browser or host exploit was run.

**Do not interpret this contract as security-complete.** The mitigation and request/browser regression are required downstream work after the Phase 1 gate; Windows workflow qualification remains a Phase 6 item.
