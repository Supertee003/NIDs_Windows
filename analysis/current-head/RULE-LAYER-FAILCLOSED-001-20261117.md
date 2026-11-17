# RULE-LAYER-FAILCLOSED-001 — Fail closed when a configured layer automaton is unavailable

**Patch:** `RULE-LAYER-FAILCLOSED-001`  
**Flow:** `DET-001` — detection identity and source-to-rule-layer selection  
**Target HEAD:** `ef728b3ae74ab9ab4dfc607181972c5bd310db1f`  
**Final HEAD / build source:** `3aafce00c8f9ce608c03583d2a04d5aa8b6f0de4`  
**Branch:** `closeout/rule-layer-failclosed-001`  
**Evidence level:** E2 (unit proof); production build passed. No E5 runtime claim.

## Patch declaration

- **Target files:** `src/pipeline/event_processor.zig`, `src/pipeline/runtime_state.zig`, `src/pipeline/rule_loader.zig`, `src/control/handler_registry.zig`.
- **Target symbols:** `resolveRuleAutomaton`, `processEvent`, layered ruleset swap state, unavailable-layer counter, `metricsSnapshot`.
- **In scope:** Once a layered ruleset has been atomically installed, a source whose configured layer has rules but no built automaton must not borrow another layer's automaton. Count payload-bearing events skipped for this condition and expose that count to operators.
- **Out of scope:** QLOSS/ETW ingress reduction, changing rule-layer ownership, rule-loader allocation fault injection, installing/restarting the service, driver signing, E5 revalidation, and the 24-hour soak.
- **Contract impact:** Additive `metrics.snapshot` JSON field `rule_layer_unavailable_events`; no event-wire schema or cross-language contract change.
- **ABI impact:** None.
- **Authority impact:** None; detection-only behavior remains in Zig and no enforcement path changes.
- **State impact:** Adds a mutex-protected `g_layered_rules_active` lifecycle bit and atomic lifetime counter `g_ac_skipped_unavailable_layer`.
- **Test impact:** Pins unavailable host-layer fail-closed selection, network-layer matching, empty-layer behavior, no-payload counter behavior, pre-layered legacy fallback, and metrics serialization.
- **Evidence impact:** Adds this E2 transaction record and an `EVIDENCE_INDEX.json` entry; machine maps are regenerated against the final build-source commit.

## Behavior and invariant

**Old flow:** After a layer-specific AC was missing, `processEvent()` fell back to `g_active_ac`, allowing an unrelated catalog—most notably network rules—to inspect the payload.

**New flow:** After the first successful layered swap, selection is layer-local. A configured-but-unavailable layer returns no automaton; a payload-bearing event increments the unavailable-layer counter. An intentionally empty layer remains a no-match without being counted as an automaton build failure. The legacy single-AC fallback remains available only before layered mode is activated.

**Invariant:** After layered activation, bytes from one event source are never evaluated by an unrelated rule-layer automaton.

## Verification

- `zig test src/all_tests.zig --test-filter RULE-LAYER` — **5/5 passed**.
- `zig fmt --check src/pipeline/event_processor.zig src/pipeline/runtime_state.zig src/pipeline/rule_loader.zig src/control/handler_registry.zig` — **passed**.
- `git diff --check` — **passed**.
- `cargo build --release` — **passed**; produced `target/release/aegis_pep.dll.lib`.
- `cmake -B build -DBUILD_KERNEL_DRIVER=OFF` and `cmake --build build --config Release` — **passed**; built user-mode adapters only. Kernel driver build was explicitly disabled.
- `zig build` — **passed** after the canonical Rust and C helper dependencies were built. The resulting `zig-out/bin/aegis_nids.exe` is 5,255,168 bytes, SHA-256 `B1A8890E2400C0417A18BB234F2687A26681A64B706BA1420F9FF8D540C24A25`.
- `zig build test --summary all` with `build/Release` prepended to `PATH` — **passed**, 8/8 build steps, 2,102 passed, 11 skipped, 0 failed.
- The unmodified default `zig build test --summary all` exposed a separate test-runner DLL search-path defect: `build.zig` links helper import libraries from `build/Release` but adds only `target/helpers` and `target/release` to the test runner PATH. A/B execution of the compiled test executable returned 0 with `build/Release` present and Windows `STATUS_DLL_NOT_FOUND` (`0xC0000135`) without it. Track this separately; do not attribute it to the rule-layer source change.
- Standards review: **0 findings**. Spec review: **0 findings**. Both reviewed the working-tree diff against target HEAD `ef728b3`.

## Result

**Build result:** PASS.  
**Test result:** PASS for the focused suite and full Zig suite when its helper DLL path is supplied; the default test invocation remains blocked by the separate `build.zig` PATH defect described above.  
**Windows result:** Windows compile/test host verification only; no service install, restart, or live runtime stimulus was performed.  
**Evidence level:** E2.  
**Rollback:** `git revert 3aafce00c8f9ce608c03583d2a04d5aa8b6f0de4` on this branch; installed runtime and service state were not changed.  
**Remaining risk:** No deterministic fault-injection test forces the production loader's AC allocation/build failure; current tests pin the selection seam and its counter semantics. Installed E5 attribution and a post-install 24-hour soak remain required for overall release closure.  
**Open blockers:** Separate fix for test-runner helper DLL PATH; QLOSS source/measurement work; final production build/sign/install flow; E5 verification and soak.  
**Completion gate:** **PASS for this source-level E2 slice only. Overall project/release closeout remains OPEN.**
