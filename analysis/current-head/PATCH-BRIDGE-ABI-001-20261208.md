# PATCH-BRIDGE-ABI-001 — Align Zig with packed Bridge Event v2 ABI

**PATCH-ID:** BRIDGE-ABI-001
**FLOW-ID:** BRIDGE-OPTIONAL-001
**TARGET HEAD:** records `35f0fd56fa9168c1df1386c396a27826a61a9b78`; build source `f42a5365c83bf2540fb0e1f661a67619585e5a45`
**FINAL SOURCE HEAD:** `4b93106fe6426c0c7cf8c210682d2539a9de8284` (source commit; records rebaseline follows)
**TARGET FILES:** `src/core/bridge_init.zig`, `src/core/nids_analyze.zig`, `bridge/aegis_ipc.hpp/.cpp`, `bridge/aegis_bridge_test.cpp`, `bridge/aegis_bridge_ctypes.py`, `brain/cython/bridge_ipc.pyx`, `shared/protocol/bridge_event_v2.md`, `tests/contracts/bridge_event_v2.bin`, `tests/brain/test_bridge_ipc.py`, `SYSTEM_MAP.json`, `FLOW_MAP.json`, `CONTRACT_MAP.json`, truth/evidence records
**TARGET SYMBOLS:** `AegisIpcEvent`, `IpcEvent`, `aegis_bridge_push_event`, `pushTier1Match`, `pushForwardedEvent`, Cython `_fill_event`, ctypes `push_event`
**IN-SCOPE:** Make the reachable Zig/C++/Python Bridge event ABI byte-identical, version-checked and pinned to one shared vector; register its authority and flow contract.
**OUT-OF-SCOPE:** CanonicalEvent wire schema, host-effect behavior, policy decisions, driver/service install, host, active soak, final release gate.

## Contract impact

Add `CONTRACT-06` for the optional packed Bridge Event v2 ABI. Layout is 76 bytes, little-endian Windows, pack/alignment 1, with schema_version 2 required at the C++ admission boundary. A shared binary golden vector is consumed by Zig, C++ and Python tests. This contract is a lossy advisory sidecar projection; its event_id/session linkage is not a canonical identity or policy input.

## ABI / authority / state impact

- ABI impact: fixes a production-reachable pointer-layout mismatch; no new host API.
- Authority impact: none; Bridge remains optional, advisory and without host-effect authority. Invalid schema versions are rejected before queue copy.
- State impact: only Bridge queue records gain a required schema-version value; daemon core event/forensic state is unchanged.
- Test impact: Zig packed-layout/vector test, C++ size/offset/version/vector tests, Python/Cython shared-vector checks.
- Evidence impact: E2 focused cross-language unit proof; no Windows DLL deployment or E5 claim.

## Old flow → new flow

**Old:** Zig passed a naturally aligned `AegisIpcEvent` with a magic/version/size prefix to C++/Python code interpreting a packed 76-byte `IpcEvent`; C++ copied 76 bytes without checking the schema.

**New:** Zig, C++ and Python/Cython all use the exact same packed 76-byte Event v2 field order; C++ refuses unsupported `schema_version` before queue insertion; all three codecs assert one shared byte vector.

## Invariant

Every Bridge producer, queue copy and consumer agrees on byte size, offsets, alignment and schema version; unavailable or invalid Bridge events never corrupt adjacent memory and never gain policy/enforcement authority.

## Verification

- Static source tracing established the prior mismatch and loaded runtime reachability.
- `zig build test`: PASS (exit 0) after adding exact 76-byte size/alignment/vector and invalid-version checks.
- `python -m pytest tests/security/test_map006_runtime_truth.py tests/brain/test_bridge_ipc.py -q`: PASS, 17 tests.
- C++ bridge harness compiled with g++ to `%TEMP%` and ran: PASS, 37/37; compile emitted existing unused pipe-name warnings.
- Cython `setup.py build_ext --inplace` compiled `bridge_ipc.pyx`, then failed its unrelated copy step because the existing `cython_regex_scan` extension was locked (`Access is denied`); focused bridge tests subsequently passed 7/7.
- `git diff --check`: PASS. No host E5, soak, release bundle, service or driver operation.
- Evidence level: E2 (unit/source verification only).
- Windows result: NOT RUN; no E5/E6/E7 claim.

## Rollback

Revert the ABI source, shared contract/vector, tests and maps as a single transaction. Do not restore the old unsafe call layout as a supported runtime path; if rollback is required, disable Zig Bridge event dispatch before restoring incompatible ABI code.

## Remaining risk / open blockers

The optional DLL has not been loaded/qualified on a Windows host at current source. Current-head Windows E5/kernel IDS remains NOT_PROVEN. Final soak stays last.

## Completion gate

PASS at E2. Source patch committed as `4b93106`; `python tools/rebuild_truth.py` and `python tools/truth.py verify` report valid at current build source. Post-commit focused MAP-006 + evidence-index tests pass 14/14. The historical/missing evidence pointers elsewhere in the index remain pre-existing; no current-host E5 or soak claim is made.
