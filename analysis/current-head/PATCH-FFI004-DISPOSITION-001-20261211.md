# FFI-004 Disposition — Patch Transaction

## Patch declaration

- **PATCH-ID:** `FFI-004-DISPOSITION-001`
- **FLOW-ID:** `POLICY-IR-OPTIONAL-001` (legacy workstream alias `FFI-004`)
- **Target HEAD:** `d816861d393e9033c366d9a28643a7c096b2d16d`
- **Target files:** `FLOW_MAP.json`; `analysis/current-head/PHASE-0-9-EVIDENCE-RECONCILIATION-20261211.md`; `docs/PROJECT-COMPLETION-PLAN.md`; `src/forensic/policy_contract.zig`; `tests/contracts/test_policy_ir_cross_language.py`; `tests/security/test_map006_runtime_truth.py`; this transaction record.
- **Target symbols:** legacy `PolicyIR`, `PolicyRule`, `ConditionType`; FFI-004 assertion tests; current `policy_plane.zig` declarations; `POLICY-IR-OPTIONAL-001` flow metadata and MAP-006 tests.
- **In scope:** clarify FFI-004 as a legacy workstream alias for the optional TypeScript JSON artifact / read-only Zig mirror; align assertions with the current representation-B Zig source; add deterministic source declaration parity checks and regression coverage; preserve historical EVT-012 and keep Phase 3 overall OPEN.
- **Out of scope:** runtime behavior, production policy source, serialization/runtime integration, any C ABI or wire change, Windows host/service/driver/runtime/soak actions, signing, release gate changes, unrelated Phase 4 shutdown work.
- **Contract impact:** documentation and source-level parity only; the optional artifact route and existing runtime PolicySet remain separate.
- **ABI impact:** none. The legacy packed declarations are explicitly not the current JSON schema or a binary ABI.
- **Authority impact:** none. TypeScript remains the authoring authority; Zig mirror/simulation remains optional/read-only; Rust PEP and host-effect authority are unchanged.
- **State impact:** no product or host state changes.
- **Test impact:** E2 source/unit evidence only; no cross-process/runtime JSON harness is claimed.
- **Evidence impact:** preserve EVT-012 as historical; add a separate current E2 record only after commit, truth-map regeneration, and final verification. No E5/E6/E7 claim.

## Completion record

**Status:** verification complete for the staged source/test slice; source commit and truth-map rebaseline pending.

- **Final HEAD:** pending source commit.
- **Files changed:** see target files above; unrelated pre-existing `.tmp/`, Phase 0 status snapshot, and release bundle remain outside the transaction.
- **Old flow → new flow:** ambiguous historical `FFI-004` tests against duplicate `POLI`/legacy enums → documented alias to `POLICY-IR-OPTIONAL-001`, with current TS/Zig declaration parity checked against `policy_plane.zig`.
- **Invariant:** the optional JSON mirror does not feed production PolicySet/PEP and makes no host-effect claim; Phase 3 remains OPEN / NOT PROVEN.
- **Build/test result:** `zig build test` PASS; focused Python MAP-006/parity tests PASS (26 passed after the duplicate-name guard); TypeScript `npm run typecheck` PASS and `npm run test:all` PASS (82 tests). `python tools/truth.py verify` before commit returned `TRUTH_INVALID` solely because the source worktree was dirty; final truth verification is pending the post-commit map rebuild.
- **Windows result:** not performed; no host operation was in scope. Windows E5 remains NOT_PROVEN.
- **Evidence level/artifact:** E2 source/unit evidence; this record plus the eventual `EVIDENCE_INDEX.json` entry. No production integration or Windows qualification claim.
- **Rollback:** revert the FFI-004 classification/test/documentation commit; do not touch protected host or soak state.
- **Remaining risk:** source regex parity proves explicit declaration values, not JSON encode/decode runtime behavior or production policy integration. Windows FFI/transport/E5, signing and soak gates remain open.
- **Open blockers:** issue #73 stays OPEN until this patch is committed and its evidence/rebaseline is verified; issue #72 remains an independent prerequisite before Phase 4 shutdown code changes; Phase 3 overall and downstream gates remain open.
- **Completion gate:** FFI-004 disposition subtask may close only after commit, rebaseline, truth verification and evidence-index update; Phase 3 overall remains OPEN / NOT PROVEN.
