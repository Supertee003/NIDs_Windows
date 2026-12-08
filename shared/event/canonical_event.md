# CONTRACT-01: Canonical Event Schema

**Contract ID:** CANONICAL_EVENT
**Version:** 1.0
**Status:** FROZEN
**Languages:** Zig, C, Rust, Go, Python

## Purpose

Single source of truth for event structure across all AEGIS subsystems.
Every sensor, detector, correlator, and policy engine MUST use this model.

## Schema

### Binary Layout (109 bytes, little-endian)

| Offset | Size | Type | Field | Description |
|--------|------|------|-------|-------------|
| 0 | 4 | u32 | magic | 0x41454731 ("AEG1") |
| 4 | 2 | u16 | version | 1 |
| 6 | 2 | u16 | struct_size | sizeof(CanonicalEvent) |
| 8 | 8 | u64 | event_id | Producer/source number on the wire; Zig assigns a separate runtime event ID at queue admission |

The queue's runtime event ID is unique within a daemon runtime and is the key
used by detection, receipts and the forensic ring. Persistent log/CLI/dashboard
lookups qualify it with `runtime_id`. A nonzero wire `event_id` is retained as
`source_event_id` for diagnostics; zero means the producer supplied no source
number. Nose's v3 producer tuple is separate provenance and remains the replay
identity for acquisition frames.
| 16 | 8 | u64 | timestamp_ms | Wall-clock epoch ms |
| 24 | 8 | u64 | monotonic_ns | Monotonic ns (in-process ordering) |
| 32 | 1 | u8 | source | EventSource enum |
| 33 | 4 | u32 | source_ip | Network byte order (0 = N/A) |
| 37 | 2 | u16 | source_port | |
| 39 | 4 | u32 | dest_ip | |
| 43 | 2 | u16 | dest_port | |
| 45 | 8 | u64 | session_id | Cross-tier correlation ID |
| 53 | 1 | u8 | protocol | IPPROTO_TCP=6, IPPROTO_UDP=17 |
| 54 | 1 | u8 | direction | 0=inbound, 1=outbound |
| 55 | 1 | u8 | layer_id | 0=TCP, 1=WFP, 2=kernel, 3=pipe |
| 56 | 1 | u8 | is_pipe | 1 if from named pipe (host event) |
| 57 | 4 | u32 | event_type | EventType enum |
| 61 | 1 | u8 | severity | 0=Low, 1=Medium, 2=High, 3=Critical |
| 62 | 4 | u32 | rule_id | Rule hash (SipHash64) |
| 66 | 8 | u64 | ruleset_version | Which ruleset version matched |
| 74 | 4 | u32 | payload_length | Original payload size |
| 78 | 8 | u64 | payload_hash | SHA-256 prefix (first 8 bytes) |
| 86 | 1 | u8 | policy_action | PolicyAction enum |
| 87 | 1 | u8 | enforcement_status | 0=pending, 1=enforced, 2=failed, 3=rolled_back |
| 88 | 1 | u8 | defcon_impact | 1-5 (5=normal, 1=critical) |
| 89 | 4 | u32 | context_flags | Bitfield: bit0=threat_intel, bit1=correlation |
| 93 | 16 | u8[16] | reserved | v1 extension area (G2 frozen layout) |

### Enums

**EventSource (u8) — MUST match Zig EventSource ordinals:**
- 0: Zig Core
- 1: WFP Sensor
- 2: Pipe Sensor
- 3: Minifilter
- 4: Pipe Monitor
- 5: Python Brain
- 6: C++ Bridge
- 7: Rust Shield
- 8: Go Aggregator
- 9: Npcap Sensor
- 10: Host Telemetry
- 11: ML Detector
- 12: Cluster Federation
- 13: Process Sensor
- 14: File Sensor
- 15: Registry Sensor
- 16: Replay Sensor
- 255: External

**EventType (u32):**
- 0: BLOCK
- 1: MATCH
- 2: FORWARD
- 3: IP_BLOCKED
- 4: REJECTED
- 5: SESSION_START
- 6: SESSION_END
- 7: RULESET_RELOAD
- 8: SHUTDOWN
- 9: STARTUP
- 0xFFFFFFFF: CUSTOM

**PolicyAction (u8):**
- 0: ALLOW
- 1: ALERT
- 2: BLOCK
- 3: QUARANTINE
- 4: RATE_LIMIT
- 5: LOG_ONLY

## Language Implementations

### Zig
File: `src/contract/canonical_event.zig`
- `CanonicalEvent` extern struct
- `serializeToBytes()` / `deserializeFromBytes()`

### C
File: `shared/schema/canonical_event_v1.h`
- `AegisCanonicalEvent` typedef struct
- `#pragma pack(push, 1)`

### Rust
File: `rust-src/canonical_event.rs` (TBD)
- `#[repr(C, packed)]`

### Go
File: `nose/canonical.go` (+ `nose/canonical_test.go`, `nose/golden_path_ffi.go`)
- 109-byte wire codec with golden-byte parity vs Zig

### Python
File: `brain/canonical_event.py`
- Pure-Python 109-byte wire codec (decode/encode, analytics only, no enforcement)

## Invariants

- Magic MUST be 0x41454731 ("AEG1")
- Version MUST be 1 (v1, frozen), 2 (v2 full IPv6 tail, see
  `shared/protocol/wire_v2.md`), or 3 (v3 bounded payload + provenance, see
  `shared/protocol/wire_v3.md`)
- Wire size MUST be 109 bytes (v1, frozen), 133 bytes (v2 = 109 + 24 tail),
  or 165 + payload_len bytes (v3 = v2 base + 32-byte envelope + 0..1024
  payload). Receivers MUST dispatch on version and MUST reject anything
  else — no silent truncation, no version fallback.
- struct_size field carries the in-memory extern-struct size of the producer
  (e.g. Zig @sizeOf = 128 due to alignment); receivers MUST validate the
  wire frame as exactly 109 bytes and MUST NOT memcpy the in-memory layout
- All fields are fixed-width (no pointers, no padding dependency)
- No i128 (not portable across languages)
- Explicit field-by-field encoding (no memcpy of struct)
- Reserved area is G2 frozen (process identity, host identity, node identity, confidence)

## References

- `shared/schema/canonical_event_v1.h` - C header (authoritative)
- `src/contract/canonical_event.zig` - Zig implementation
- `src/contract/wire_event.zig` - Wire protocol wrapper
- `CONTRACT_MAP.json` - Contract registry
