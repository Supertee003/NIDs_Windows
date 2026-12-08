# CONTRACT-12: ETW Native Helper C ABI v1 (x64 Windows)

**Status:** source-recorded private ABI; not frozen as a distributable interface. C types are private to `src/windows/etw_native.c`. A later shared-header extraction must preserve this layout or version the ABI.

## Ownership and entrypoints

The native ETW helper (`aegis_etw_helper.dll`) owns ETW controller/session handles, the ProcessTrace consumer thread, and its callback lock. Zig owns `EtwSource` and registers a C-callable callback. ETW records are host telemetry/evidence; they do not authorize policy or host effects.

- `aegis_etw_start(const char *session_name, const uint8_t (*providers)[16], size_t provider_count) -> int`: session name is NUL-terminated UTF-8; each provider is 16 GUID bytes. `0` means ready. Negative helper results include `-1` already active, `-2` allocation failure, `-3` consumer thread creation failure, `-4` no provider enabled, `-5` invalid name, `-6` provider unregistered, `-7` registration query inconclusive, `-10` readiness event creation failure. Other nonzero ETW status values are failures.
- `aegis_etw_stop(const char *session_name) -> int`: `0` only after controller stop and consumer join. `-8` means controller stop failed; `-9` means consumer close/join failed. On failure, the native helper retains resources required for retry and Zig surfaces worker failure.
- `aegis_etw_set_callback(callback, ctx) -> int`: installs the C ABI callback/context; returns `0`. Event record and extension data pointers are borrowed and valid only for the callback duration. Stop disables the callback under the callback lock before session teardown.
- `aegis_etw_query_stats(aegis_etw_stats_t *out) -> int`: `0` is successful; `-1` null output, `-2` no active session, `-3` scratch allocation failure, and any nonzero ControlTrace status is unavailable. On failure Zig does not publish invented zero counters.

## Layouts (Windows x64 default C ABI alignment)

`aegis_etw_event_t` and Zig `NativeEtwEvent` are 80 bytes. Required offsets:

| Field | Offset | Type |
|---|---:|---|
| `event_id` | 0 | u32 |
| `provider_guid` | 4 | u8[16] |
| `version` / `channel` / `level` / `opcode` | 20 / 21 / 22 / 23 | u8 each |
| `task` | 24 | u16 |
| `keyword` | 32 | u64 |
| `timestamp_ns` | 40 | i64 |
| `process_id` / `thread_id` | 48 / 52 | u32 each |
| `image_base` | 56 | u64 |
| `image_size` | 64 | u32 |
| `ext_data_len` | 68 | u16 |
| `ext_data_offset` | 72 | u32 |
| total size | 80 | default C ABI alignment |

`aegis_etw_stats_t` and Zig `EtwSessionStats` are 16 bytes: `events_lost@0`, `realtime_buffers_lost@4`, `log_buffers_lost@8`, `free_buffers@12`, each u32.

The event extension data is a bounded, little-endian TLV area owned by the native helper. It starts with magic `0x54474541` (`AEGT`); tags 1–5 identify image, command line, file, registry, and parent PID. Tag `0x7fff` carries raw extended data. Event struct offsets and TLV data are not serialized CanonicalEvent and must not be passed under another FFI contract.

## Verification and limits

This records the source mirror and current entrypoint/error behavior. C compile-time field-offset assertions, an executable C/Zig ABI harness, C helper build, and Windows E5 runtime qualification are not present/proven. The local environment has CMake but no `cl.exe` or MSBuild compiler. Phase 3 must add both-side layout assertions and a Windows ABI harness before this private ABI can be called frozen.
