# CONTRACT-12: ETW Native Helper C ABI v1 (x64 Windows)

**Status:** frozen source contract v1. The distributable declarations live in [`etw_native_abi.h`](etw_native_abi.h); the C helper includes that header and the Zig mirror carries matching compile-time size/offset assertions. Windows DLL compilation/loading and runtime qualification remain separate Phase 6 evidence.

## Ownership and entrypoints

The native ETW helper (`aegis_etw_helper.dll`) owns ETW controller/session handles, the ProcessTrace consumer thread, and its callback lock. The public C declarations are in `shared/abi/etw_native_abi.h`; the implementation owns all opaque session state. Zig owns `EtwSource` and registers a C-callable callback. ETW records are host telemetry/evidence; they do not authorize policy or host effects.

- `aegis_etw_start(const char *session_name, const uint8_t (*providers)[16], size_t provider_count) -> int`: session name is NUL-terminated UTF-8; each provider is 16 GUID bytes. `0` means `OpenTraceW` returned a valid consumer handle and the readiness event was observed, not merely that `StartTraceW` succeeded. Negative helper results include `-1` already active, `-2` allocation failure, `-3` consumer thread creation failure, `-4` no provider enabled, `-5` invalid name, `-6` provider unregistered, `-7` registration query inconclusive, `-10` readiness event creation failure, `-11` consumer open failure, `-12` readiness timeout, `-13` readiness wait failure, and `-14` QPC clock unavailable. Other nonzero ETW status values are failures. A failed start attempts controller stop and worker join; if cleanup itself fails, resources remain available to a later `stop` retry.
- `aegis_etw_stop(const char *session_name) -> int`: `0` only after controller stop and consumer join. `-8` means controller stop failed; `-9` means consumer close/join failed. On failure, the native helper retains resources required for retry and the Zig wrapper preserves a cleanup-pending state so `stop` can be retried even after `running` becomes false.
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
| `timestamp_ns` | 40 | i64 (QPC ticks converted to nanoseconds) |
| `process_id` / `thread_id` | 48 / 52 | u32 each |
| `image_base` | 56 | u64 |
| `image_size` | 64 | u32 |
| `ext_data_len` | 68 | u16 |
| `ext_data_offset` | 72 | u32 |
| total size | 80 | default C ABI alignment |

`aegis_etw_stats_t` and Zig `EtwSessionStats` are 16 bytes: `events_lost@0`, `realtime_buffers_lost@4`, `log_buffers_lost@8`, `free_buffers@12`, each u32.

The session requests QPC timestamp mode (`Wnode.ClientContext = 1`). The native callback converts the signed event QPC tick value using the session's `QueryPerformanceFrequency` result before setting `timestamp_ns`; it never exposes raw QPC ticks under the nanosecond label. Invalid/unrepresentable ticks are logged and rejected rather than wrapped. The portable `etw_native_runtime.h` helper is shared by production and the test harness for readiness classification, stop result classification, and overflow-checked conversion.

The event extension data is a bounded, little-endian TLV area owned by the native helper. It starts with magic `0x54474541` (`AEGT`); tags 1–5 identify image, command line, file, registry, and parent PID. Tag `0x7fff` carries raw extended data. Event struct offsets and TLV data are not serialized CanonicalEvent and must not be passed under another FFI contract.

## Verification and limits

`tests/contracts/etw_native_abi_harness.c` is a side-effect-free executable contract harness. Besides ABI layout, it exercises readiness/open/timeout/wait outcomes, stop/join outcomes, QPC conversion and invalid/overflow inputs without opening an ETW session. Build it with the same Windows compiler as the helper (`cl /W4 /std:c11 ...`) and require `ETW_NATIVE_ABI_OK`. The local repository proof includes this harness and Zig compile-time layout/timestamp-forwarding assertions; a Windows C helper build, DLL load, and ETW E5 runtime qualification are not claimed here and remain Phase 6 evidence.
