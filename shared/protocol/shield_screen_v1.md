# Optional Shield Screening ABI v1

## Disposition

`shield/` is an optional SUPPORT provider. The daemon may dynamically load
`sec_monitor.dll` during startup and report `shield_loaded=true`. The current
production source has no caller of `shield_screen.screen()`, so it does not
consume screening verdicts and reports `payload_screening=false`.

This contract describes the declared provider ABI only. It does not claim a
production payload path, screening coverage, detection contribution, or host
effect. Any future runtime integration requires a separate vertical slice and
must preserve the detection-only authority boundary.

## ABI

```c
int32_t aegis_shield_screen(const uint8_t *payload, uintptr_t length);
```

The Rust provider exports an unsafe C ABI function. `0` means clean, a positive
value means suspicious, and a negative value means rejected input. The Zig
wrapper maps an absent provider or unresolved export to `unknown`.

The ABI is runtime-looked-up with `std.DynLib`; it is not linked into the
canonical executable. The provider currently has Rust-local unit coverage;
the C ABI has no production caller or end-to-end event-flow proof.

## Status

- Version: 1
- Classification: optional SUPPORT
- Production consumption: NOT_WIRED
- Host-effect authority: none
- Current production evidence level for verdict consumption: E0
