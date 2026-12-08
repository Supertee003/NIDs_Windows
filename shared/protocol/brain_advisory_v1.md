# CONTRACT-11: Brain Advisory Protocol v1 (Observed Legacy Form)

**Status:** implemented but unversioned on the wire; this document records the current source behavior. It does not claim a frozen compatibility guarantee. Phase 3 must version and harden this protocol before it is treated as a stable public interface.

## Direction A — Zig offer to Python Brain

- Producer: Zig `event_processor.brainInspect`, only when the optional Brain path is enabled and `rule_id != 0`.
- Transport: one UTF-8 JSON body per UDP datagram to `127.0.0.1:9999`. The Brain binds only to loopback. The offer is fire-and-forget; the live pipeline does not wait for a response.
- Current fields: `source` (`zig_pipeline`), `src_ip` (dotted IPv4 text), `attack_type` (Zig event-kind tag), `policy` (Zig action tag), `severity` (`Low|Medium|High|Critical`), and `rule_id` (u32).
- Authentication: when `AEGIS_BRAIN_SECRET` is configured on both processes, Zig prefixes the exact JSON bytes with 64 lowercase hexadecimal HMAC-SHA256 characters and `.`. Without the secret, the body is sent bare. A configured receiver rejects missing or invalid MACs. HEALTH probes are liveness-only and remain open by design.
- Delivery: Zig has a bounded 1,000-entry retry spool. It drops the oldest item and increments its drop counter when full. A successful UDP send means the datagram was handed to the local socket, not that Brain processed it.

## Direction B — Python Brain finding to Zig

- Producer: Python `build_sensor_payload`; transmission occurs only with `AEGIS_SENSOR_PIPE=1`.
- Transport: one UTF-8 JSON document per message-mode write to `\\.\pipe\aegis_sensor_pipe_t1`. The pipe ACL permits SYSTEM and Administrators only. Cython is primary; ctypes is a byte-equivalent fallback. There is no length prefix, acknowledgement, or reply. The current Zig reader has a 4 KiB buffer.
- Fields: `source` (`brain_tier2`), `attack_type`, numeric `rule_id` (u32; non-numeric text IDs are converted with FNV-1a), `severity` (`Low|Medium|High|Critical`), `src_ip`, `dst_ip`, `src_port`, `dst_port`, and `protocol` (`TCP|UDP|ICMP`). Numeric rule severity 0..3 is serialized as those four labels, respectively.
- Zig recognizes `source=brain_tier2`, assigns Brain provenance and anomaly kind, and copies valid rule/network metadata into a fresh queued event. Unknown/missing fields remain permissive in this legacy form; they do not establish authenticated detection truth. A successful sender write is not proof of queue admission or downstream detection.

## Authority and known limits

Both directions are optional advisory/telemetry integrations. Brain findings enter the normal Zig event path and are evidence only; the message cannot authorize a policy action or host effect. The current wire has no explicit schema version. The pipe relies on its admin-only ACL rather than a message MAC. There is no end-to-end acknowledgement, and current JSON validation is permissive. These limits remain visible until a separate versioning/security slice closes them.
