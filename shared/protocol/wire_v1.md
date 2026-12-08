# AEGIS Wire Protocol v1 (STEP 2 — Explicit Encoding, Complete)

## Status: FROZEN — Changes require protocol version bump

This document is the frozen **v1 canonical-event encoding** spec, not the
active Nose pipe framing spec. Production codecs exist in Zig (authoritative)
and Go (Nose); C/C++ and reference Python are test/reference codecs. The Rust
canonical codec is TBD and the Python brain codec is not production-wired, so
"all languages byte-identical" is not a production guarantee here.

## Wire Frame Layout — LEGACY WEV1 ONLY

> **LEGACY WEV1 container, not the active Nose pipe frame.** The live writer
> (`nose/pipe_writer.go`) and reader (`src/capture/nose_pipe_reader.zig`) use a
> 4-byte little-endian length prefix plus the raw canonical frame: v1 = **113**,
> v2 = **137**, v3 = **169..1193** bytes on the wire
> (`src/forensic/integration_contract.zig:19-25`). The 16-byte WEV1 header
> below survives only in legacy forensic compatibility tests.

A legacy WEV1 frame consists of a 16-byte header followed by a variable-length payload:

```
+----------------+----------------+----------------+----------------+
| magic (4)      | version (2)    | payload_type(2)| payload_len(4) |
+----------------+----------------+----------------+----------------+
| crc32 (4)                          |
+------------------------------------+
| payload (variable, e.g. 109 bytes for canonical event)        |
+----------------------------------------------------------------+
```

Total **legacy WEV1** canonical event frame = 16 (header) + 109 (payload) = **125 bytes**. The active Nose pipe v1 frame is **113 bytes** (4-byte length prefix + 109-byte canonical payload).

## Wire Header (16 bytes, little-endian, explicit field-by-field encoding)

```
Offset  Size  Field              Description
0       4     magic              0x57455631 ("WEV1")
4       2     protocol_version   1
6       2     message_type       0=event, 1=command, 2=ack, 3=heartbeat
8       4     payload_length     Length of payload following header
12      4     crc32              CRC32 of payload
```

### STEP 2 MUST rules for header encoding:
- Use `writeInt(u32, ..., .little)` / `writeInt(u16, ..., .little)` (or equivalent in other languages)
- **NO** `memcpy(struct)` — breaks across compilers due to padding
- **NO** `@ptrCast` / pointer cast — not portable
- **NO** `#pragma pack(push, 1)` with raw struct cast — relies on compiler-specific behavior
- Fixed offsets: magic@0, version@4, payload_type@6, payload_length@8, crc32@12

### Reference encoders (STEP 2):
- Zig: `wire_event.zig::serializeHeader(buf, header)` / `deserializeHeader(bytes)`
- C++: `shared/wire/wire_codec.h::aegis_wire_encode_header()` / `aegis_wire_decode_header()`
- Python: `shared/wire/wire_codec.py::WireCodec.encode_header()` / `decode_header()`

## Payload Types

| Type | Value | Description |
|------|-------|-------------|
| Canonical Event | 0 | Serialized AegisCanonicalEvent (109 bytes) |
| Command | 1 | Control message (reload, shutdown) — 4-byte cmd_id + variable data |
| Ack | 2 | Acknowledgement |
| Heartbeat | 3 | Keepalive |

## Canonical Event Payload (109 bytes, explicit field-by-field encoding)

```
Offset  Size  Field
0       4     magic (0x41454731, "AEG1")
4       2     version (1)
6       2     struct_size
8       8     event_id (producer/source number; Zig assigns runtime ID at admission)
16      8     timestamp_ms (u64, was i64 in STEP 0)
24      8     monotonic_ns (u64, was i128 in STEP 0)
32      1     source
33      4     source_ip
37      2     source_port
39      4     dest_ip
43      2     dest_port
45      8     session_id
53      1     protocol
54      1     direction
55      1     layer_id
56      1     is_pipe
57      4     event_type
61      1     severity
62      4     rule_id
66      8     ruleset_version
74      4     payload_length
78      8     payload_hash
86      1     policy_action
87      1     enforcement_status
88      1     defcon_impact
89      4     context_flags
93      16    reserved — G2 frozen layout:
              [0..4]   process_id (u32 LE, 0 = N/A)
              [4..8]   parent_process_id (u32 LE)
              [8]      process event type (HIDS)
              [9]      process integrity level
              [10]     HIDS flag
              [11..15] node_id (u32 LE, 0 = unknown) — federation host identity
              [15]     confidence (0-100, 0 = unknown)
Total:  109 bytes
```

### ContextFlags transport-metadata lane (RB-021-NOSE-FLAGS)

The bytes and field offsets above are unchanged. The `context_flags` u32 has
an established extension area (RAG uses bits 0..3 and the L7 classifier uses
bits 8..13). The canonical Nose capture path now allocates the following
previously unused bits to carry observed TCP control metadata:

```
bit 24      TCP_FLAGS_VALID (0 = no flag evidence, 1 = lane is valid)
bits 16..23 raw TCP flags byte (FIN=0x01, SYN=0x02, RST=0x04,
            PSH=0x08, ACK=0x10, URG=0x20, ECE=0x40, CWR=0x80)
bits 25..31 reserved, must stay 0
```

Absence (valid bit clear) is distinct from an observed zero flags byte.
This is a semantic allocation inside an existing u32, not a wire-layout
change: v1 stays 109 bytes, v2 stays 133 bytes, and codecs that do not
interpret the lane continue to round-trip `context_flags` verbatim.

### STEP 2 MUST rules for payload encoding:
- Same explicit `writeInt` / `readInt` approach as header
- **NO** `memcpy(event_struct)` — even with `#pragma pack(push, 1)`, struct layout varies by language (Rust enum tags, Zig extern alignment, etc.)
- **NO** `i128` for `monotonic_ns` (STEP 1 fix — not portable across languages)
- **NO** `i64` for `timestamp_ms` (STEP 1 fix — negative timestamps make no sense and break ABI)

### Reference encoders (STEP 2):
- Zig: `canonical_event.zig::serializeToBytes(event, buf)` / `deserializeFromBytes(bytes)`
- C++: `shared/wire/wire_codec.h::aegis_wire_encode_event()` / `aegis_wire_decode_event()`
- Python: `shared/wire/wire_codec.py::WireCodec.encode_event()` / `decode_event()`

## CRC32

- Polynomial: IEEE 802.3 (same as `std.hash.Crc32` in Zig, `zlib.crc32` in Python, `crc32` in Go's `hash/crc32` package with `crc32.IEEETable`)
- Computed over the payload bytes only (not the header)
- Stored at header offset 12 (little-endian u32)

## Test Vectors

```
tests/contracts/canonical_event.bin  — Binary canonical event payload (109 bytes)
tests/contracts/wire_event.bin       — LEGACY WEV1 frame (125 bytes = 16 header + 109 payload); NOT the active Nose pipe frame
tests/contracts/test_vectors.json    — Human-readable expected field values
```

Implemented codecs (Zig, Go, C/C++, reference Python) must produce bytes identical to the canonical vectors for the same input. This is not a claim about a Rust production codec or a production-wired Python codec.

## Cross-Language Verification

`tests/contracts/generate_test_vectors.py` generates the canonical test vectors.
Each language's wire codec must pass:

1. Encode a known event → bytes match `wire_event.bin` exactly
2. Decode `wire_event.bin` → all fields match expected values in `test_vectors.json`
3. Round-trip (encode → decode) preserves all fields
4. CRC32 mismatch → reject
5. Wrong magic → reject
6. Wrong version → reject
7. Short buffer → reject

## Versioning

- `EVENT_MAGIC` (0x41454731) and `WIRE_MAGIC` (0x57455631) are permanent identifiers — never change for v1 events
- `EVENT_VERSION` (1) and `WIRE_VERSION` (1) bump on schema-breaking changes
- Receivers MUST validate magic + version before reading any other field
- `struct_size` is the producer's in-memory layout tag (128), **not** a wire length and not a forward-compatibility escape hatch. Live receivers require the exact wire length for the declared version (109 bytes for v1); unknown trailing bytes are rejected, never skipped (see `shared/event/canonical_event.md` and `wire_v2.md`)
