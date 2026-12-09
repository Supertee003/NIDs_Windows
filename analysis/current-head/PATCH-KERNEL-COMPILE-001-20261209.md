# PATCH-KERNEL-COMPILE-001

**PATCH-ID:** KERNEL-COMPILE-001
**FLOW-ID:** HOST-001, MINIFILTER-TEARDOWN-001, WFP-TELEMETRY-001
**TARGET HEAD:** build source `d775b4f` (no source change)
**TARGET FILES:** none; this is a build/verification record
**SCOPE:** compile-only proof for both kernel drivers and every user-mode language component on the project Windows host.

## What was executed

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wdk_build_production.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/wdk_build_minifilter.ps1
cargo build --release
cmake -B build -S . && cmake --build build --config Release
(cd nose && go build -o aegis-nose.exe .)
zig build test
```

## Result

- Toolchain present: VS 2022 Enterprise MSVC 14.44.35207, WDK 10.0.28000.0 (`ntoskrnl.lib` in `Lib\10.0.28000.0\km\x64`), CMake, Go, Zig 0.13.0, cargo.
- `aegis_wfp.sys` — BUILD OK, 41,472 bytes, SHA-256 `027CA7AB245D1AA802515C6AC0C73A03E8D2E4B4E803CD598963F65E98A19645`.
- `aegis_minifilter.sys` — BUILD OK, 10,240 bytes, SHA-256 `DA36F42C309597EF3E1FAC83F1979AA5FB4D7A344D90E29139B10530639E4BF1`.
- `aegis_pep.dll`, `aegis_etw_helper.dll`, `aegis_fim_helper.dll`, `aegis_wfp_user.dll`, `aegis-nose.exe` all built.
- `zig build test` exit 0.

## What this does not prove

No driver was signed, installed, loaded, or unloaded. No service restart, capture run, ETW session or cross-process pipe test was performed. Phase 0 still protects the owner's active soak window and forbids loading a different build on this host. The earlier statement that the WDK was unavailable on this host was incorrect and is corrected in the phase record.

**EVIDENCE LEVEL:** E3 for compile/build (component build on the target OS). Load/lifecycle remains E0/ NOT_PROVEN.
**ROLLBACK:** none; build outputs are untracked (`build/`, `target/`, `zig-out/`, `*.exe`, `*.dll` are gitignored).
**OPEN BLOCKERS:** issue #50 signed kernel load/unload; Phase 2/6 Windows host window.
**COMPLETION GATE:** Phase 6 compile portion PASS; load/install portion OPEN.
