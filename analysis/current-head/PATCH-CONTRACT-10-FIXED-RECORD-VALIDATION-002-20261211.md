# CONTRACT-10 Fixed-Layout Record Validation

**Date:** 2026-12-11  
**Status:** IMPLEMENTED AND TESTED; commit/rebaseline pending because the authorized source worktree remains dirty  
**Target HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`  
**Final HEAD:** unchanged at `78b61d3813ad1a92326d283d4cae03d7315594cc`; no commit is claimed  
**Working-tree condition:** dirty before and after this transaction; `python tools/truth.py verify` remains invalid only for `source-worktree DIRTY`

## Patch transaction

- **PATCH-ID:** `CONTRACT-10-FIXED-RECORD-VALIDATION-002`
- **FLOW-ID:** `FFI-003` — minifilter callback/ring record → Zig reader validation → canonical host telemetry
- **TARGET FILES:** `src/capture/minifilter_reader.zig`, `drivers/minifilter/aegis_minifilter.h`, `CONTRACT_MAP.json`, `analysis/current-head/PATCH-CONTRACT-10-MINIFILTER-VERSION-VALIDATION-20261210.md`, and this record
- **TARGET SYMBOLS:** `isValidRecord`, `AEGIS_EVENT_RECORD_ABI_VERSION`, `CONTRACT_MAP.json::CONTRACT-10`
- **IN SCOPE:** validate only the properties carried by the current wire record—exact fixed size and bounded `NameLen`; retain the version integer only as local schema/build metadata; correct the contract map and supersede the former unsupported peer-version claim.
- **OUT OF SCOPE:** adding a wire version field, changing the record layout or producer/consumer ABI, WDK build/sign/load, Filter Manager lifecycle, host services, and soak activity.
- **CONTRACT IMPACT:** the record has no per-record version field. The reader cannot detect a peer's same-size layout or semantic mismatch. Bad size or `NameLen` is rejected before path decode and submission.
- **ABI IMPACT:** none. `_AEGIS_EVENT_RECORD` remains 472 bytes; `NameLen` is at offset 28 and `Path` at offset 30.
- **AUTHORITY IMPACT:** none. Minifilter remains observe-only telemetry; it cannot authorize policy or host effects.
- **STATE IMPACT:** no driver, service, port, installed bundle, or protected soak state was changed.
- **TEST IMPACT:** record-boundary tests cover valid size, undersized/oversized size, and out-of-range `NameLen`; they make no peer-version assertion.
- **EVIDENCE IMPACT:** E2 repository unit/component proof only; no Windows E5 evidence.

## Flow and invariant

**Old flow:** the reader compared the local version constant with the same local constant, which did not validate a producer's peer version, then checked the record size. The prior record incorrectly described that tautological comparison as version validation.

**New flow:** the reader checks `Size == 472` and `NameLen <= 220` before path conversion, deduplication, pacing, or submission. `AEGIS_EVENT_RECORD_ABI_VERSION` is explicitly local metadata and is not a validator input. The old patch record is marked HISTORICAL and retracts the peer-version claim.

**Invariant:** a record is submitted only when its declared fixed size and bounded name length are valid. Unknown event ordinals retain the existing file-domain fallback. Same-size peer semantic/layout drift remains outside this wire contract's detection capability.

## Verification

| Check | Result |
|---|---|
| Red test, `zig test src/capture/minifilter_reader.zig --test-filter "record validator rejects malformed fixed-layout records"` before implementation | Expected compile failure: obsolete function signature required 2 arguments; found 1. |
| Focused green test using the direct file entrypoint | PASS, 1/1. |
| Focused green test using `zig test src/all_tests.zig --test-filter "record validator rejects malformed fixed-layout records"` | PASS, 1/1; this is the repository-correct module root. |
| `zig build test` | PASS, explicit exit code 0. Expected negative-path fixture logs were emitted. |
| `zig test src/capture/minifilter_reader.zig` without a test filter | Not a valid project invocation: Zig rejected sibling imports outside that file's module root. This is an invocation limitation; the repository-root focused test and project test target passed. |
| `git diff --check` | Exit 0. Git emitted line-ending normalization warnings for existing working-copy files; no whitespace errors. |
| `python tools/truth.py verify` | `TRUTH_INVALID` only for `<source-worktree> DIRTY`; ancestry, source-path status, and all machine-map source SHA checks passed at HEAD `78b61d3`. This does not certify the dirty source tree. |

## Evidence level and Windows result

**E2 repository unit proof.** No E3 system-integration or E5 Windows driver result is claimed for this patch. No WDK driver build, install, port connection, load/unload, signing, service action, or soak action was performed. The updated machine-map wording is present in the working tree but cannot yet be considered a committed current-source map; the evidence index and all maps must be rebaselined after the complete source transaction is committed.

## Rollback

Revert only this transaction's changes to `src/capture/minifilter_reader.zig`, the CONTRACT-10 comment in `drivers/minifilter/aegis_minifilter.h`, the CONTRACT-10 object wording in `CONTRACT_MAP.json`, and the supersession annotation in the older patch record. Preserve the wire layout. Do not reset or clean the working tree or touch unrelated pending user records.

## Remaining risk, blockers, and completion gate

The current record cannot identify a peer built with a same-size but semantically different layout. Adding runtime peer-version validation requires a separately approved cross-language ABI change, with producer, consumer, and shared vectors updated together. Driver lifecycle/signing and Windows E5 remain open under issue #50; protected soak candidate reconciliation remains open under issue #70. The source worktree is still dirty, so commit, current-source map/evidence rebaseline, and clean `truth.py verify` remain pending.

- **CONTRACT-10 fixed-record repository slice:** PASS at E2 behavior/test level.
- **Phase 3 Windows integration:** NOT_PROVEN.
- **Release:** NOT SHIPPABLE; release signature and soak gates remain OPEN.
