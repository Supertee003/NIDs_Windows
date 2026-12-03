# RULE-COVERAGE-001 — WFP L4 flags + explicit regex contract

**PATCH-ID:** `RULE-COVERAGE-001`  
**FLOW-ID:** `DETECTION-L4-KERNEL`, `DETECTION-R2003`  
**TARGET HEAD:** `f0baadf9205a69ea0fc3e27a26eb7968e71cbb40`  
**FINAL HEAD:** recorded in the follow-up records commit (source commit is the commit titled `PATCH-ID: RULE-COVERAGE-001-20261203`)

## Scope and contract

This transaction closes the source/test portion of the WFP L4 coverage gap and makes the existing regex ownership explicit. The WFP 48-byte header ABI is unchanged. Outbound TCP records set `flags` bit 1 only after validating the transport header and place the raw TCP flags byte in the low byte of the existing `reserved` field. Inbound WFP records remain flagless because their producer contract starts at application payload. A valid zero byte remains distinguishable from absent evidence.

`configs/Rules.json` and the required legacy mirror now declare `pattern_contract.match_pattern = zig_authoritative` and `pattern_contract.regex_pattern = tier2_advisory`. Zig continues to compile only `match_pattern`; the Python Tier-2 compiler fails closed unless this ownership split is declared. The regex path is advisory analytics only and does not authorize host effects.

## Files and symbols

- `drivers/wfp_callout/aegis_wfp.h`: `AEGIS_EVENT_FLAG_TCP_FLAGS_VALID`.
- `drivers/wfp_callout/aegis_wfp_payload.h`: `aegis_wfp_get_tcp_flags()`.
- `drivers/wfp_callout/aegis_wfp_callout.c`: `AegisWfpEmitRecord()` producer encoding.
- `src/policy/wfp_ioctl.zig`: matching flag constant and frozen header contract.
- `src/capture/wfp_telemetry.zig`: `ParsedRecord.tcp_flags`, parser, and `decodedFrame()` propagation.
- `src/pipeline/event_processor.zig`: WFP L4 gate requires canonical TCP-flag validity evidence.
- `tests/wfp/wfp_payload_slice_test.c`: valid/invalid/inbound flag extraction cases.
- `tests/security/test_detection_contract_pin.py`: explicit regex advisory contract and fail-closed compiler test.
- `tools/aegisctl.py`, `tools/aegisctl/api/control_api.py`: validation, mutation preservation, and advisory compiler guard.
- `configs/Rules.json`, `config/Rules.json`: catalog and mirror metadata.

## Flow change

Old flow: WFP producer emitted a fixed header without raw TCP flag evidence → WFP consumer could not safely populate the ContextFlags TCP lane → L4 rules were restricted to Npcap.

New flow: outbound WFP TCP header → validated raw flags in `reserved` low byte + validity bit → Zig parser optional evidence → `canonical.setTcpFlags()` → queue sidecar → WFP L4 matching only when validity is present. No-validity rows cannot match fabricated zero flags.

## Verification evidence

- `zig build test --summary all` with a fresh cache directory (`2026-12-03`): **PASS**, `3343/3353` passed, `10` skipped, `8/8` build steps succeeded (`run test` 2110 passed / 10 skipped, `run test` 1233 passed). An earlier cached run reported `8/8` steps without counts; the fresh run is the recorded number.
- WFP C helper harness, compiled with `zig cc -std=c11 -Wall -Wextra -Werror -I drivers/wfp_callout`: **PASS**, `WFP payload slice/flags tests: PASS (7 cases)`.
- `cmake -B build -DBUILD_KERNEL_DRIVER=OFF && cmake --build build --config Release`: **PASS**; `aegis_etw_helper.dll`, `aegis_fim_helper.dll`, and `aegis_wfp_user.dll` built. The kernel driver was intentionally not built (command selected `BUILD_KERNEL_DRIVER=OFF`) and no signing/install operation was performed.
- `python tools/aegisctl.py rules validate`: **VALID: 23 rules checked**; active daemon rules `23` matched the validated catalog.
- Focused Python regression: **31 passed** (`tests/wfp/test_wfp_payload_slice.py`, `tests/security/test_detection_contract_pin.py`, `tests/tools/test_soak_monitor_guard.py`).
- `git diff --check`: **clean** (exit 0; only CRLF-normalization warnings from git).
- Driver callout compile: **NOT RUN**. The repository has no WDK project for `drivers/wfp_callout`, and a manual `cl /c` against the installed WDK 10.0.28000.0 headers fails inside `fwpsk.h` (kernel/user header mixing) before reaching the changed code, so no compile claim is made for `aegis_wfp_callout.c`; the flag producer is E1 source inspection plus the E2 helper-level compile above.

## Evidence level and boundary

Local source/component evidence is **E2**, with native user-mode build evidence at component-build level. No E3 lab packet proof, E5 Windows driver/host proof, driver signing, installation, service restart, capture-topology change, or soak claim is made here. `python tools/truth.py verify` currently reports `TRUTH_INVALID` only because the source worktree is dirty; the pre-existing maps retain the recorded build-source commit and were not regenerated or broad-staged in this uncommitted transaction.

## Invariants

- WFP event header remains 48 bytes and its stride/offsets are unchanged.
- No canonical wire ABI change and no codec/vector update is required.
- Valid zero TCP flags are evidence; missing validity is absence.
- Inbound WFP records never guess flags from application payload.
- Regex metadata never becomes Zig detection authority or host-effect authority.
- Detection-only posture remains unchanged.

## Rollback and remaining risk

Rollback is limited to this transaction's source/test/catalog edits; no binary or host state was changed. Remaining risks are real Windows driver build/signing/installation and E3/E5 packet-path qualification, plus the separate R2003 command-line producer limitation and broader 23-rule sensor evidence gap.

**Completion gate:** source/test portion PASS; host/lab qualification remains open and must not be represented as closed by this record.
