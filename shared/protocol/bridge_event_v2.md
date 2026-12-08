# Optional Bridge Event v2 ABI

This is an optional advisory sidecar record, not `CanonicalEvent` and not the production Go Nose wire format. It has no policy or host-effect authority.

## Layout

The record is little-endian, packed, alignment 1, and exactly 76 bytes. Field offsets are: `event_type` 0, `source_ip` 4, `dest_ip` 8, `source_port` 12, `dest_port` 14, `protocol` 16, `direction` 17, `layer_id` 18, `tier_result` 19, `payload_length` 20, `rule_id` 24, `severity` 28, `reserved` 32, `timestamp` 36, `source_pid` 44, `defcon_impact` 48, `event_id` 52, `schema_version` 60, `confidence` 62, `provenance` 63, `parent_pid` 64, `evidence_offset` 68, and `evidence_length` 72.

`schema_version` must equal 2 at C++ queue admission. The `event_id` field is reserved for context/session correlation; it is not a canonical event identity and must not be used for identity joins or policy decisions.

`tests/contracts/bridge_event_v2.bin` is the shared 76-byte golden vector. Zig, C++, Python and Cython implementations must preserve the layout and version check together.
