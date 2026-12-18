# CONTRACT-04: Control Protocol (IPC)

**Contract ID:** CONTROL_PROTOCOL
**Version:** 1.0
**Status:** FROZEN

> This header describes the frozen **v1** section below only. The daemon speaks
> **v2** ("Version 2 (ACTIVE...)" near the end of this file); v1 is history, not
> the active wire path. Freshness and `(request_id, nonce)` replay are declared
> in v1 and are **not enforced** on active v2.

**Languages:** TypeScript, Python, Zig

## Purpose

Defines the control-plane IPC protocol between CLI/TUI/Web and Zig Runtime.
TypeScript/Python submit commands; Zig validates and executes.
Privileged actions flow through Rust PEP (never direct to WFP). *(v1 historical posture; active v2 block/quarantine handlers refuse host effects — detection-only, see `src/control/handler_registry.zig:2197-2208`.)*

## Transport

Named pipe: `\\.\pipe\aegis_control`
- Bidirectional
- JSON messages
- One request per connection (connect → read → respond → disconnect)

## Message Format

### Request
```json
{
    "command": "string",
    "payload": { ... }
}
```

### Response
```json
{
    "ok": true|false,
    "data": { ... } | null,
    "error": "string" | null
}
```

## Commands

| Command | Role | Description |
|---------|------|-------------|
| `status` | READ | System status (uptime, packets, flows, incidents) |
| `version` | READ | Version string |
| `HEALTH` (alias `health.check`) | READ | Health check results; `data` is the RUNTIME_CONTRACT.md §4.1 payload |
| `rules.list` | READ | List loaded rules |
| `rules.reload` | PRIVILEGED | Reload Rules.json (changes detection content — S1-04) |
| `incidents.list` | READ | List open incidents |
| `federation.status` | READ | Federation status |
| `block.request` | OPERATE | Request IP block (PEP-gated) |
| `unblock.request` | OPERATE | Request IP unblock (PEP-gated) |
| `quarantine.request` | OPERATE | Request quarantine (PEP-gated) |
| `daemon.shutdown` | PRIVILEGED | Shutdown daemon |

## Authorization

### Roles (strictly ordered)
```
READ < OPERATE < PRIVILEGED
```

### ACL
- Each caller must be explicitly allowed for a role
- No catch-all "Everyone" principal
- Privileged commands require PEP validation

### Security
- Request freshness: `now_ms` within `[issued_at_ms, issued_at_ms + timeout_ms]`
- Replay protection: single-use `nonce` consumed once (bounded 1024-entry ring); `request_id` is a validated correlation echo (32 hex when present, echoed as `client_request_id`), not part of the replay key
- Audit trail: every decision logged

## Protocol Version

```json
{
    "magic": "0x4354524C",
    "version": 1,
    "request_id": "u64",
    "caller_id_hash": "u64",
    "role": "u8",
    "command": "u8",
    "issued_at_ms": "u64",
    "timeout_ms": "u32",
    "nonce": "u64"
}
```

## Invariants

- Named pipe is the ONLY control-plane transport
- Privileged actions MUST flow through Rust PEP
- No UI may become an authoritative state owner
- Every command is audited (request_id, caller, role, decision)
- Request timeout prevents stale command execution

## References

- `src/policy/control_ipc.zig` - Zig implementation
- `tools/aegisctl.py` - Python CLI
- `ts_policy/src/` - TypeScript policy authoring
- `CONTRACT_MAP.json` - Contract registry

---

# Version 2 (ACTIVE — the daemon speaks this; v1 above is frozen history)

**Supersedes:** the v1 command table and references below remain frozen and
are kept for history. The active implementation is
`src/control/protocol.zig` (`CONTROL_PROTOCOL_VERSION = 2`) with handlers
in `src/control/handler_registry.zig`. The v1 reference
`src/policy/control_ipc.zig` (binary fixed-header design) has zero
production importers: its role/ACL/freshness concepts were inherited by the
v2 JSON protocol, but it is NOT the wire path. Transport, message format,
roles, and invariants from v1 are unchanged; what changed is the command
table (33 dotted commands + aliases) with per-command roles and
mutation/postcondition flags.

## v2 command table (authority: `Command.fromString` + `contract()`)

| Command | Role | Mutation | Description |
|---------|------|----------|-------------|
| `system.status` | READ | no | Show daemon status |
| `system.health` | READ | no | Health check |
| `system.version` | READ | no | Show version |
| `system.diagnose` | READ | no | Run diagnostics |
| `runtime.start` | PRIVILEGED | yes | Start runtime |
| `runtime.stop` | PRIVILEGED | yes | Stop runtime |
| `runtime.restart` | PRIVILEGED | yes | Restart runtime |
| `rules.list` | READ | no | List rules |
| `rules.show` | READ | no | Show rule details |
| `rules.validate` | READ | no | Validate rules |
| `rules.reload` | PRIVILEGED | yes | Reload rules into engine (S1-04: detection-content mutation) |
| `events.count` | READ | no | Event count |
| `events.stats` | READ | no | Event statistics |
| `events.tail` | READ | no | Recent events |
| `queue.stats` | READ | no | Queue ingress per source plus pipeline latency snapshot |
| `sensor.adapters` | READ | no | List Npcap adapters and the sensor's current binding |
| `sensor.bind` | PRIVILEGED | yes | Rebind the packet sensor to another adapter (acquisition only; no host effect) |
| `incidents.list` | READ | no | List incidents |
| `incidents.show` | READ | no | Show incident details |
| `xdr.list` | READ | no | List advisory XDR evidence incidents (read-only, never a host action) |
| `xdr.verify` | READ | no | Replay-verify persisted advisory XDR snapshots (read-only, proves replay integrity; receipt tokens are not persisted) |
| `policy.list` | READ | no | List policies |
| `policy.validate` | READ | no | Validate policies |
| `policy.verify` | OPERATE | no | Verify policy signatures |
| `policy.simulate` | OPERATE | no | Simulate policy execution |
| `policy.enable` | PRIVILEGED | yes | Enable policy evidence verdicts; gates only the evidence label, never detection or a host effect (read-back postcondition) |
| `policy.disable` | PRIVILEGED | yes | Disable policy evidence verdicts; detection, forensic records and PEP branch are unchanged (read-back postcondition) |
| `policy.reload` | PRIVILEGED | yes | Re-read `configs/policies.json` and atomically swap the live evidence-verdict set; counter moves only after the swap |
| `forensics.list` | READ | no | List forensic records |
| `forensics.show` | READ | no | Show forensic record |
| `forensics.verify` | OPERATE | no | Verify forensic integrity |
| `forensics.export` | PRIVILEGED | yes | Export forensic data |
| `forensics.replay` | PRIVILEGED | yes | Replay forensic sequence |
| `enforcement.status` | READ | no | Enforcement status |
| `enforcement.simulate` | OPERATE | no | Simulate enforcement |
| `enforcement.verify` | OPERATE | no | Verify enforcement |
| `enforcement.block` | PRIVILEGED | yes | Block an exact flow through Rust PEP |
| `enforcement.unblock` | PRIVILEGED | yes | Remove a filter by receipt filter_id |
| `enforcement.two_person` | PRIVILEGED | yes | Two-person rule on/off (Rust PEP) |

`forensics.list`, `forensics.show`, and `forensics.export` include an additive
`direction` field for canonical network events (`0` inbound, `1` outbound).
Records written before direction metadata was available report `null`.
| `enforcement.approve` | PRIVILEGED | yes | One-shot second-human approval |
| `enforcement.quarantine` | PRIVILEGED | yes | Quarantine an exact flow (severity-gated, DECISION_QUARANTINE receipt) |
| `metrics.snapshot` | READ | no | Metrics snapshot |
| `logs.tail` | READ | no | Recent log entries |
| `federation.status` | READ | no | Federation cluster status |
| `daemon.shutdown` | PRIVILEGED | yes | Shutdown daemon |

> **Production posture:** production builds are detection-only.
> `enforcement.block` and `enforcement.quarantine` answer
> `PREVENTION_GATE_CLOSED` / `UNAVAILABLE` and never reach the PEP effect
> path. `enforcement.unblock` is cleanup-only: it removes an exact filter by
> receipt ID and cannot create one. The table describes the retained control
> surface, not a production enforcement capability.

Legacy aliases (accepted, same command): `status`, `health`, `health.check`,
`version`.

### v2 request envelope (ACTIVE, enforced at dispatch)

Every v2 request on `\\.\pipe\aegis_control` MUST be one JSON object with:

```json
{
  "command": "system.health",
  "payload": {},
  "protocol_version": 2,
  "request_id": "<32 hex chars>",
  "nonce": "<32 hex chars>",
  "issued_at_ms": <integer unix milliseconds>
}
```

`src/control/handler_registry.zig` rejects a missing/unknown
`protocol_version`, a malformed `nonce`, and an `issued_at_ms` outside the
symmetric 60-second freshness window. `src/control/replay_guard.zig` consumes
each nonce once in a bounded 1024-entry ring; an exact replay answers
`REPLAY_DENIED`. `request_id`, when present, must be 32 hex chars (validated
before replay recording, `INVALID_REQUEST_ID` otherwise) and is echoed in
success/error envelopes as `client_request_id` for correlation.
Caller role is **never** read from JSON — it comes from the
impersonated Windows token. The ring is process-local: a daemon restart resets
it, which is an explicit limitation until a persisted replay ledger exists.
No HMAC is used: the pipe ACL plus token impersonation authenticate the caller,
so a shared secret would add a key-distribution fiction rather than authority.

All active Python producers use `tools/aegisctl/envelope.py`; hand-built
literal control requests are no longer valid v2 requests.

Honest-state notes (read before automating these):
- `runtime.start` is an idempotent assertion against the serving owner; it
  never creates a second worker set.
- `runtime.stop` / `runtime.restart` are registered but answer
  `NOT_IMPLEMENTED` / `UNAVAILABLE` until a daemon supervisor owns a
  verified stop/join/start transaction. They never report a fabricated
  success (DEADCODE-QUARANTINE decision, pinned in handler tests).
- `incidents.show` requires `{"id": <u64>}` and returns that one incident,
  looked up in the full tracker table (not the bounded list view); a miss
  answers `INCIDENT_NOT_FOUND`. `incidents.list` remains the bounded
  detail view (`incident_view_cap`).

## Retired names (v1-era, UNKNOWN_COMMAND on v2 daemons)

These names appear in v1-era docs and the dead `tools/aegisctl/commands/`
package. Nothing in the active tree sends them and the v2 map has no
entries for them — a daemon answers UNKNOWN_COMMAND. Do not use in
runbooks or automation:

- `block.request` → use `enforcement.block` (privileged, receipt postcondition)
- `unblock.request` → use `enforcement.unblock` (privileged, by filter_id)
- `quarantine.request` → no active equivalent (list-only CLI surface)
- `block_request`, `enforce_push` (underscore variants from the dead package)

## v2 references (active)

- `src/control/protocol.zig` - command table, roles, envelope (`CONTROL_PROTOCOL_VERSION = 2`)
- `src/control/handler_registry.zig` - handlers
- `tools/aegisctl.py` - Python CLI (pipe-only client)
- `src/policy/control_ipc.zig` - UNLINKED reference (T16 concepts only, not the wire path)
