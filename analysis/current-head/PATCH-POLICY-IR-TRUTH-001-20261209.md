# POLICY-IR-TRUTH-001 — TypeScript Policy IR Boundary

## Patch declaration

- **PATCH-ID:** POLICY-IR-TRUTH-001
- **FLOW-ID:** POLICY-IR-OPTIONAL-001; DASHBOARD-NATIVE-001; DASHBOARD-NATIVE-SENSOR-001; DASHBOARD-WEB-001
- **TARGET HEAD:** records HEAD `f5de981e040675b43f56e07c784b74c096ca6138`; build source `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83`
- **TARGET FILES:** `SYSTEM_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `FLOW_MAP.json`, `tests/security/test_map006_runtime_truth.py`, `EVIDENCE_INDEX.json`, `docs/PROJECT-COMPLETION-PLAN.md`, generated truth inventories, this report
- **TARGET SYMBOLS:** CONTRACT-05; TypeScript policy, native dashboard, web dashboard authority/boundaries; POLICY-IR-OPTIONAL-001; MAP-006 policy/flow checks
- **IN-SCOPE:** Correct mapped policy artifact ownership/consumption; describe current dashboard routes; pin source-to-map edges; rebuild machine truth and record E2 evidence.
- **OUT-OF-SCOPE:** Runtime behavior, policy decisions, direct TS-to-Rust wiring, host effects, Windows qualification, soak operation, and owner-maintained soak/T20 files.
- **CONTRACT IMPACT:** Clarifies existing CONTRACT-05 as deterministic offline JSON authoring, owner-controlled artifact placement, optional Zig verification mirror, and read-only simulation. Rust PEP receives its distinct Zig FFI request through CONTRACT-02.
- **ABI IMPACT:** None.
- **AUTHORITY IMPACT:** None added. TS authoring and dashboard surfaces remain presentation/authoring only; no host-effect authority.
- **STATE IMPACT:** Machine-readable records only; no runtime/config/host state.
- **TEST IMPACT:** MAP-006 regression checks CONTRACT-05/source seams and complete/resolvable component-flow references.
- **EVIDENCE IMPACT:** Adds POLICY-IR-TRUTH-001-E2-20261209.

## Patch result

- **FINAL HEAD:** `97a13d84c57b6f6ade7c6b62d7b6fefd1d27ff02` (records-only; build source remains `81b7a3e`)
- **FILES CHANGED:** declared maps, MAP-006, completion plan, evidence index, generated truth inventories, and this report. User-maintained soak/T20 edits are excluded.
- **OLD FLOW → NEW FLOW:** CONTRACT-05 claimed TypeScript Policy IR fed Zig and Rust PEP → TS exports deterministic JSON/optional signature; operator places optional artifact; Zig may load a verify-only mirror for read-only simulation; the canonical runtime PolicySet is separate and Rust PEP has no direct TS artifact input. Dashboard component edges are explicit.
- **INVARIANT:** Optional IR absence/invalidity cannot replace the runtime PolicySet, create an event-time decision, or authorize a host effect.
- **BUILD RESULT:** Not run; no build-source files changed.
- **TEST RESULT:** `python -m pytest tests/security/test_map006_runtime_truth.py -q` — 19 passed.
- **WINDOWS RESULT:** Not claimed; this records/source consistency patch does not establish E5.
- **EVIDENCE LEVEL:** E2 (automated source/map regression only).
- **EVIDENCE ARTIFACTS:** This report; `EVIDENCE_INDEX.json`; MAP-006 output.
- **ROLLBACK:** Revert this records-only patch; no runtime artifact or host state to restore.
- **REMAINING RISK:** Phase 1 remains OPEN; full dependency/failure/lifecycle and Windows DLL/dashboard qualification remain unproven.
- **OPEN BLOCKERS:** Full Phase 1 exit gate remains open; issue #62 closed after commit and evidence verification.
- **COMPLETION GATE:** Reconciliation slice passes at E2 after truth verification and records commit; does not close Phase 1 or authorize later phases.

## Source observations

`src/daemon.zig` labels the loader a verify-only mirror and says it never replaces the runtime PolicySet. `src/control/handler_registry.zig` exposes `policy.simulate` and reports when no TS IR is loaded. `ts_policy/src/exporter.ts` returns deterministic JSON text and performs no file write. `src/policy/pep_bindings.zig` remains a separate ABI surface.
