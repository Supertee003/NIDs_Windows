# Mouth Health Projection v1

**Status:** records the current optional operator component behavior. The control-pipe dependency remains governed by `CONTRACT-04`.

## Endpoints

- Mouth accepts a local Windows named-pipe probe at `\\.\pipe\aegis-mouth-health`.
- Mouth queries the Zig daemon at `\\.\pipe\aegis_control` with the read-only `system.health` command. The request is bounded to a 1,000 ms read budget and 256 KiB response cap.

## Response

The health response is one JSON object with `op` (`HEALTH`), `state`, `status`, `component`, `subsystem`, `version`, `pid`, `uptime_ms`, `last_event_ms`, `probe_latency_ms`, `counters` (`in_events`, `out_events`, `errors`, `dropped`) and `deps` (currently `core` with `RUNNING` or `UNREACHABLE`). Counters describe Mouth's observed log-event and flushed-health-response work.

The daemon is the DEFCON authority. When `system.health` cannot be queried or validated, Mouth may show a log-derived DEFCON as a labeled diagnostic fallback. A successful health query reports core reachability; it does not imply payload screening, policy authority, or host effects. Mouth is an optional presentation component and has no mutation or enforcement authority.

## Failure behavior

An absent, malformed, oversized, or timed-out daemon response makes the dependency probe unavailable and permits only the explicitly labeled log-derived fallback. A non-Windows build has no named-pipe client and reports core unreachable.
