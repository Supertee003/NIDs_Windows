# PATCH-PHASE-3-5-ETW-DASHBOARD-001

**Date:** 2026-12-10
**Target HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`
**Final source identity:** uncommitted working tree; no new source SHA is claimed
**Status:** repository slice implemented and verified; Windows/browser qualification remains open

## Patch transaction

- **PATCH-ID:** `PHASE-3-5-ETW-DASHBOARD-001`
- **FLOW-ID:** `FFI-002` (ETW helper → Zig telemetry) and `OPERATOR-001` (dashboard request/projection boundary)
- **Target files:**
  - `shared/abi/etw_native_abi.h`
  - `shared/abi/etw_native_abi.md`
  - `src/windows/etw_native.c`
  - `src/windows/etw_realtime.zig`
  - `tests/contracts/etw_native_abi_harness.c`
  - `tests/security/test_map006_runtime_truth.py`
  - `CONTRACT_MAP.json`
  - `docs/runtime/DASHBOARD_HTTP_CONTRACT.md`
- **In scope:** public ETW ABI ownership, C/Zig layout parity, side-effect-free ABI harness, truthful dashboard contract/security documentation.
- **Out of scope:** ETW session start/stop on the host, DLL loading, driver/service mutation, browser automation, authentication, host effects, and release promotion.
- **Contract impact:** CONTRACT-12 is now a frozen v1 public-header source contract; CONTRACT-13 is a frozen source boundary contract with explicit request-provenance guards and open browser qualification.
- **ABI impact:** no byte-layout change; the existing 80-byte event and 16-byte stats layouts are moved to a shared declaration source and asserted on both sides.
- **Authority impact:** none; ETW remains host telemetry/evidence only and the dashboard remains a presentation/control client.
- **State impact:** none on the host; no service, driver, pipe, or installed bundle was changed.
- **Test impact:** added executable C layout harness; extended Zig and map assertions; existing dashboard mutation-guard tests remain the browser-boundary repository proof.
- **Evidence impact:** E2 source/contract proof only. No E5 claim.

## Flow change and invariant

**Old flow:** private C typedefs in `etw_native.c` → separately mirrored Zig extern structs → documentation described a private/unfrozen ABI; dashboard contract documentation claimed guards were absent even though source/tests had them.

**New flow:** `etw_native_abi.h` is the C declaration source → C compile-time assertions and implementation include → Zig compile-time size/offset assertions → `etw_native_abi_harness.c` executable layout check. Dashboard documentation now reflects the implemented `X-Aegis-Console`, same-origin, Fetch Metadata, and strict JSON guards while keeping authentication and browser/E5 limitations explicit.

**Invariant:** all cross-language ETW consumers use the same v1 fixed layout; callback pointers remain borrowed for callback duration; no telemetry or operator surface gains host-effect authority; unavailable/degraded data is never promoted to READY.

## Verification

- `zig build test` — **PASS**, exit 0.
- `gcc -std=c11 -Wall -Wextra tests/contracts/etw_native_abi_harness.c ...` followed by harness execution — **PASS**, output `ETW_NATIVE_ABI_OK`.
- Focused repository suite:
  - `tests/security/test_etw_lifecycle_contract.py`
  - `tests/security/test_etw_session_name.py`
  - `tests/security/test_map006_runtime_truth.py`
  - `tests/tools/test_web_dashboard.py`
  - **81 passed** with workspace-local pytest basetemp.
- Static checks — public header included by C helper; duplicate private event typedef absent; harness exists; `git diff --check` clean for the changed slice.
- `python tools/truth.py verify` — **NOT VALID / expected while source worktree is dirty**, unresolved `<source-worktree>`. No SHA was fabricated and no user-owned records were reset.

## Evidence level

**E2 repository contract/unit proof.** The harness and Zig assertions prove layout compatibility in the checked source/toolchain context. The focused lifecycle and dashboard tests prove source-level behavior. This does not prove Windows DLL load, ETW provider registration, signed driver lifecycle, browser rendering, or production workflow.

## Remaining blockers

1. Windows C helper/DLL build and load plus live ETW provider registration remain Phase 6/E5 work.
2. Interactive browser workflow/security proof remains open under issue #65; Flask test-client coverage is not browser E5.
3. CONTRACT-10 minifilter version/size validation and Windows lifecycle qualification remain separate work.
4. Truth maps cannot be promoted to a new source SHA until the source transaction is committed/reconciled with the pre-existing user-owned working tree.
5. Release remains `NOT_SHIPPABLE`; signing and final soak are unchanged.

## Rollback

Revert only the files listed in this transaction, or restore the previous private CONTRACT-12 declarations and documentation. Do not use `git reset --hard` or clean the working tree because it contains pre-existing user-owned records and audit changes.

## Completion gate

- **Phase 3 slice:** PASS at E2 source/contract level; Windows integration NOT_PROVEN.
- **Phase 4 slice:** PASS for the exercised ETW shutdown/lifecycle invariants at E2; host recovery NOT_PROVEN.
- **Phase 5 slice:** PASS for source/API request guards and dashboard projections at E2; browser workflow NOT_PROVEN.
- **Overall Phases 3–5:** NOT CLOSED as release gates until their required predecessor/current-source integration and host/browser evidence are separately produced.
