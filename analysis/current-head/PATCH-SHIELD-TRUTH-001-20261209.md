# SHIELD-TRUTH-001 — Provider availability vs. active screening

**PATCH-ID:** `SHIELD-TRUTH-001`
**FLOW-ID:** `SHIELD-OPTIONAL-001`
**Target HEAD:** `d843f7e5d05f7b7401cbf546e0a25952a8e4bd96`
**Source code commit:** `057d199a72585ac929f6a39d7bbebe7dc565d70e`
**Final source/build HEAD:** `6950fbe07a27979c4cfb9fd1345e5cafacf72dd6`
**Disposition:** Shield remains optional SUPPORT; the daemon may load/probe the DLL, but the production flow does not consume screening verdicts.

## Patch transaction

- **Target files/symbols:** `src/policy/tier3_state.zig` (`payload_screening`, `shield_loaded`, `markReady`); `src/daemon.zig` (Shield load probe); `src/policy/shield_screen.zig` (provider contract docs); `src/control/handler_registry.zig` (`enforcementStatus`); dashboard projection; `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `runtime_manifest.json`, `build_truth.json`, `AI_CONTEXT.md`; `shared/protocol/shield_screen_v1.md`.
- **In scope:** report DLL availability independently from active screening; state the current production disposition; pin it with regression tests.
- **Out of scope:** adding a screening call into detection/policy, Windows deployment, service changes, ABI changes, host effects, and soak.
- **Contract impact:** additive `CONTRACT-07` documents the existing declared C ABI and explicitly marks production consumption `NOT_WIRED`. Existing control JSON fields retain their names; `payload_screening` now truthfully means a production flow consumes results.
- **ABI impact:** none. No C struct, DLL export, wire bytes, or control protocol envelope changed.
- **Authority impact:** none; no policy or host-effect authority added. PEP/detection-only scope is unchanged.
- **State impact:** `shield_loaded=true` means successful DLL load; `payload_screening` remains false until a production caller actually consumes verdicts.
- **Test impact:** Zig serialization regression, MAP-006 source/map regression, dashboard operator projection expectation.
- **Evidence impact:** E2 only. No Windows E5 or live payload-screening claim.

## Flow change

**Old claim:** Shield provider loading was represented as `payload_screening=true`, and some current-facing descriptions implied that screening results were part of the runtime flow.

**New flow:** daemon startup → optional DLL load/probe → `shield_loaded` availability signal. The Rust screening API is declared and tested in isolation, but has no production caller; `payload_screening=false` and no event or policy edge is claimed.

**Invariant:** Loading a provider never proves its capability is consumed. No Shield result is represented as a detection, policy verdict, authorization, or host effect.

## Verification

- `zig build` — PASS.
- `zig build test` — PASS (full project test graph; command exit 0).
- `cargo test --release` in `shield/` — PASS, 5/5 unit tests.
- `python -m pytest -q tests/security/test_map006_runtime_truth.py tests/runtime/test_operator_contracts.py` — PASS, 24 passed.
- `zig fmt --check` on the four modified Zig files — PASS.
- `git diff --check` — PASS (Git emitted only its CRLF normalization notices).
- Windows host verification — NOT RUN; no host DLL loading or payload screening is claimed.

## Evidence and rebaseline

- `tests/security/test_map006_runtime_truth.py::test_shield_provider_load_is_not_reported_as_active_screening`
- `tests/runtime/test_operator_contracts.py`
- `shared/protocol/shield_screen_v1.md`
- `python tools/rebuild_truth.py` regenerated current-source maps and reported `TRUTH_VALID` at `6950fbe`. The source-code behavior fix is commit `057d199`; adding the shared Shield contract legitimately advances the source/build baseline under ADR-0008 because `shared/protocol/` is in the source inventory.

## Rollback

Revert source commit `057d199` and the associated records-only commits `6950fbe` plus the evidence-summary rebaseline commit. Do not restore only one status field or one map; rollback the whole patch transaction together.

## Remaining risk and open blockers

- Shield verdict consumption remains NOT_WIRED by explicit v1.1 disposition; activating it requires a separate payload seam and vertical slice.
- Windows DLL loading and native dashboard workflow remain NOT_PROVEN.
- Phase 1 component census and UI matrix remain OPEN. This patch closes only the Shield classification contradiction; phases 2–7 remain gated by their predecessors.
- Current release remains NOT SHIPPABLE; release signature and final soak gates remain OPEN. Soak remains last.

**Completion gate:** PASS for the Shield load-vs-consume consistency issue at E2; NOT a PASS for the Phase 1 census or project completion.
