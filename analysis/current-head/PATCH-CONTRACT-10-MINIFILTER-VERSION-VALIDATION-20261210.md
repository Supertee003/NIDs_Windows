# PATCH-CONTRACT-10-MINIFILTER-VERSION-VALIDATION

**Date:** 2026-12-10  
**Target HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`  
**Final source identity:** uncommitted working tree; no new source SHA is claimed  
**Status:** HISTORICAL — superseded by `PATCH-CONTRACT-10-FIXED-RECORD-VALIDATION-002-20261211.md`; do not use this record as evidence of peer-version validation.

> **Correction:** The 472-byte wire record has no version field. The former `isValidRecord` argument compared a local constant with itself and did not detect a peer's version. That claim is retracted. The corrected reader validates only exact `Size` and bounded `NameLen`; same-size semantic/layout mismatches remain undetectable without a separately approved ABI change.

## Patch transaction

- **PATCH-ID:** `CONTRACT-10-MINIFILTER-VERSION-VALIDATION-001`
- **FLOW-ID:** `FFI-003` — minifilter callback/ring record → Zig reader validation → canonical host telemetry
- **Target files:** `drivers/minifilter/aegis_minifilter.h`, `src/capture/minifilter_reader.zig`, `CONTRACT_MAP.json`
- **In scope:** fixed-layout ABI identity, fail-closed record validation, hermetic malformed-record tests, contract-map reconciliation.
- **Out of scope:** driver installation, port connection, signed package loading, host lifecycle, ring-overflow qualification, and soak operation.
- **Contract impact:** CONTRACT-10 is frozen as version 1. The deployed 472-byte record remains unchanged. `AEGIS_EVENT_RECORD_ABI_VERSION` is a build/contract identity because the wire record has no additional version field.
- **ABI impact:** no byte-layout change. Size remains 472 bytes and `Path` remains at offset 30.
- **Authority impact:** none. Minifilter remains host telemetry only and cannot authorize policy or host effects.
- **State impact:** none on the host. No driver, service, port, or installed bundle was changed.
- **Test impact:** the reader validates exact `Size`, bounded `NameLen`, and the expected ABI version before `submitRecord`.

## Flow change and invariant

**Old flow:** the reader checked only the record size before decoding and submitting a record. CONTRACT-10 was documented as legacy and unversioned.

**New flow:** the reader checks the frozen version identity, exact 472-byte size, and `NameLen <= Path[220]` before path conversion, deduplication, pacing, and submission. Malformed records are skipped and never reach the telemetry pipeline.

**Invariant:** a record is submitted only when its fixed ABI identity and bounded fields are valid. Unknown event ordinals remain telemetry and use the existing file-domain fallback.

## Verification

- `zig build test` — **PASS**, exit 0.
- Focused repository suite — **PASS**, 81 passed in 7.22 seconds.
- `python scripts/check_summary.py` — **PASS**, `SUMMARY_VALID`.
- `python tools/truth.py verify` — **TRUTH_INVALID only for `source-worktree DIRTY`**. Head, source ancestry, source paths, and all machine-map SHA checks passed. The dirty state includes pre-existing user/audit changes and this uncommitted patch.
- No Windows E5 evidence was produced.

## Evidence level

**E2 repository contract/unit proof.** The Zig tests cover valid, undersized, oversized, wrong-version, and invalid-name-length records. Compile-time assertions cover record size and field offsets.

## Remaining blockers

1. Windows driver build, signing, installation, load/unload, and Filter Manager port qualification remain open under issue #50.
2. Ring overflow and host lifecycle behavior require a controlled Windows E5 run.
3. Release remains `NOT_SHIPPABLE`; signing material and the final soak gate remain open.
4. The truth verifier remains blocked by the dirty source worktree until the complete authorized source transaction is reconciled.

## Rollback

Revert only the three target files listed above. Do not reset or clean the working tree because it contains pre-existing user-owned records and audit changes.

## Completion gate

- **CONTRACT-10 repository slice:** PASS at E2.
- **Phase 3 integration:** repository contract closure improved; Windows integration remains NOT_PROVEN.
- **Phases 3–5 release gates:** NOT CLOSED until required Windows/browser evidence and predecessor/current-source reconciliation are complete.
