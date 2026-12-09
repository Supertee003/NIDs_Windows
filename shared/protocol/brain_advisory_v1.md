# CONTRACT-11: Brain Advisory Protocol v2

**Status:** frozen version field and fail-closed input rules at E2 (source
tests only; no Windows cross-process proof). The file name keeps its v1
history for link stability. Version 2 adds an explicit `v` field and strict
refusal rules; version 1 documents without `v` stay accepted during the
migration and are counted as legacy.

## Version negotiation

| Inbound document | Disposition |
|---|---|
| `"v": 2` | v2, subject to the strict field rules below |
| no `v` field | v1 legacy, accepted with legacy permissiveness, counted in `wire_versions.v1_legacy` |
| `"v": 1` (explicit) | treated as v1 legacy, same as absent |
| `"v"` present but not the integer `2`/`1` (text, boolean, unknown number) | refused before any field is read, counted as `bad_version` |
| body that is not a JSON object | refused, counted as `malformed` |
| v2 Brain document with a missing/unknown `severity`, a `rule_id` outside `1..u32`, or an unparsable `src_ip` | refused before any field is applied, counted as `rejected_malformed` on the Zig side |

The producer always emits `v: 2`. The receivers must not infer a version from
field presence and must not guess at an unknown version.

## Direction A — Zig offer to Python Brain

- Producer: Zig `event_processor.brainInspect`, only when the optional Brain path is enabled and `rule_id != 0`.
- Transport: one UTF-8 JSON body per UDP datagram to `127.0.0.1:9999`. The Brain binds only to loopback. The offer is fire-and-forget; the live pipeline does not wait for a response.
- Fields: `v` (integer `2`), `source` (`zig_pipeline`), `src_ip` (dotted IPv4 text), `attack_type` (Zig event-kind tag), `policy` (Zig action tag), `severity` (`Low|Medium|High|Critical`), and `rule_id` (u32).
- Authentication: when `AEGIS_BRAIN_SECRET` is configured on both processes, Zig prefixes the exact JSON bytes with 64 lowercase hexadecimal HMAC-SHA256 characters and `.`. Without the secret, the body is sent bare. A configured receiver rejects missing or invalid MACs. HEALTH probes are liveness-only and remain open by design.
- Delivery: Zig has a bounded 1,000-entry retry spool. It drops the oldest item and increments its drop counter when full. A successful UDP send means the datagram was handed to the local socket, not that Brain processed it. There is no acknowledgement in either direction; `wire_versions` and the drop counters are the only receiver-side visibility.

## Direction B — Python Brain finding to Zig

- Producer: Python `build_sensor_payload`; transmission occurs only with `AEGIS_SENSOR_PIPE=1`.
- Transport: one UTF-8 JSON document per message-mode write to `\\.\pipe\aegis_sensor_pipe_t1`. The pipe ACL permits SYSTEM and Administrators only. Cython is primary; ctypes is a byte-equivalent fallback. There is no length prefix, acknowledgement, or reply. The current Zig reader has a 4 KiB buffer.
- Fields: `v` (integer `2`), `source` (`brain_tier2`), `attack_type`, numeric `rule_id` (u32; non-numeric text IDs are converted with FNV-1a), `severity` (`Low|Medium|High|Critical`), `src_ip`, `dst_ip`, `src_port`, `dst_port`, and `protocol` (`TCP|UDP|ICMP`). Numeric rule severity 0..3 is serialized as those four labels, respectively.
- Zig recognizes `source=brain_tier2` only after the version and strict field checks pass. It then assigns Brain provenance and anomaly kind and copies the valid rule/network metadata into a fresh queued event. A refused document is not queued; the sensor path logs the refusal and increments its rejected-document counter. A successful sender write is still not proof of queue admission or downstream detection.

## Authority and known limits

Both directions are optional advisory/telemetry integrations. Brain findings
enter the normal Zig event path and are evidence only; the message cannot
authorize a policy action or host effect. The pipe relies on its admin-only
ACL rather than a message MAC, and there is no end-to-end acknowledgement.
Version 2 closes the unversioned/permissive wire gap for the fields above; it
does not add authentication to the pipe, retry, or delivery confirmation.
Cross-process Windows proof stays with Phase 6.

## Shared vectors

- `shared/vectors/brain_sensor_v1.json` — legacy v1 payload form (no `v`).
- `shared/vectors/brain_sensor_v2.json` — versioned cases, legacy acceptance
  case, and rejected cases. Consumed by both `tests/brain/test_sensor_pipe.py`
  and the Zig reader test in `src/core/nids_capture.zig`.
