# Patch Plan (PREPARED — DO NOT APPLY YET) — F-02/F-03 hygiene — 2026-12-17

**Status: PREPARED ONLY.** Applying this plan changes the build source, which
re-opens `release_signature` (signed tree predates the new runtime),
`clean_host_e5` (no deploy of the new source), and `soak_24h` (the running
window qualifies the deployed `9c7ff59` bundle only). It therefore requires,
before application: (1) the current soak window closed, and (2) an explicit
owner decision to advance to a new candidate (re-sign by owner → redeploy →
fresh 24 h soak). Ship `9c7ff59` as-is vs. next-cycle-with-this-patch is an
owner choice, not an agent default.

```
PATCH-ID:        PATCH-F02-F03-HYGIENE-001 (proposed)
FLOW-ID:         FFI-002 (F-03, Zig <-> C++ WFP lifecycle); CONTROL-001 (F-02 handler sites)
TARGET HEAD:     main @ fbeb30c (build source 9c7ff59) at plan time
TARGET FILES:    src/windows/aegis_wfp.c; src/capture/flow_engine.zig; src/control/handler_registry.zig
TARGET SYMBOLS:  aegis_wfp_open; flow_engine removal-append sites; handler_registry delete/error-reply sites
```

## F-03 — unchecked WFP provider/sub-layer registration (LOW)

- **Problem:** `aegis_wfp_open()` ignores the return values of
  `FwpmProviderAdd0` (`src/windows/aegis_wfp.c:41`) and `FwpmSubLayerAdd0`
  (`:49`) and returns 0. A failed registration is reported as success; later
  provider operations then fail without a diagnosable cause.
- **Root cause:** return-value handling was never added when the helper was
  reduced to lifecycle-only (mutation removed, II05).
- **Smallest correction (proposed diff):**

```c
DWORD rc = FwpmProviderAdd0(g_engine_handle, &provider, NULL);
if (rc != ERROR_SUCCESS) { FwpmEngineClose0(g_engine_handle); g_engine_handle = NULL; return (int)rc; }
...
rc = FwpmSubLayerAdd0(g_engine_handle, &sublayer, NULL);
if (rc != ERROR_SUCCESS) { FwpmEngineClose0(g_engine_handle); g_engine_handle = NULL; return (int)rc; }
return 0;
```

  Same error convention the function already uses for `FwpmEngineOpen0` (`:34`),
  so no ABI change; callers already receive an `int` status. Verify all callers
  of `aegis_wfp_install` treat nonzero as failure before applying.
- **Contract/ABI/security impact:** none to wire contracts; `aegis_wfp_user.dll`
  export list unchanged; behavior strictly more fail-closed.

## F-02 — silent empty catch on production paths (LOW)

- **Problem:** 72 `catch {}` sites in Zig production files (count includes test
  blocks). Production-path samples swallow errors with no log:
  `flow_engine.zig:428,468` (`to_remove.append(...) catch {}` — OOM would skip
  flow removals silently), `handler_registry.zig:2097,2149`
  (`deleteFileAbsolute catch {}` — stale files may survive unreported),
  `handler_registry.zig:341` (error-reply WriteFile, best-effort by design).
- **Root cause:** fire-and-forget style used during rapid development; no
  logging convention was applied at these sites.
- **Smallest correction:** instrument ONLY the production-path sites above
  (recount excluding test blocks at implementation time) with a one-line
  `std.log.warn(...)` carrying operation + error; keep the swallow behavior
  (no control-flow change, no new failure modes). Leave test-block catches and
  the best-effort reply write as-is unless implementation review shows a
  diagnosability need.
- **Contract/ABI/security impact:** none; log output gains warn lines on
  already-failing operations only.

## Test plan (when/if applied, on the new candidate)

1. `cmake -B build -S . && cmake --build build --config Release` (fresh —
   do not reuse a stale `build/Release`; see the 2026-12-17 baseline note on
   the stale `aegis_etw_query_stats` lib), `cargo build --release`, `zig build`.
2. `zig build test` exit 0; `cargo test --release` exit 0; `go test ./...` ok.
3. `pytest tests/contracts tests/security tests/forensics -q` (default
   basetemp) all passed.
4. Host E5 smoke in the release window: install new bundle, preflight PASS
   (4 bindings), service RUNNING `degraded=false`, counters 0 — then owner
   re-signs the new tree and a fresh 24 h soak arms. Nothing at E5 may be
   claimed from steps 1–3.

## Rollback

- Pre-deploy: `git revert` of the patch commit restores `9c7ff59` source.
- Post-deploy: redeploy the previous owner-signed bundle `02f1f19c…`
  (retained in `release/`), re-run preflight, re-arm/verify soak state per
  the release ledger. No data-format or wire change is involved.

## Acceptance criteria

- `aegis_wfp_open` returns nonzero and closes the engine on provider/sublayer
  failure (unit-level: existing Zig tests green; host-level: E5 smoke above).
- The instrumented sites emit a warn log on failure (code inspection + test log).
- `final_audit` truth/component gates PASS at the new build source; release
  gates re-close only through the full re-sign → redeploy → soak sequence.
