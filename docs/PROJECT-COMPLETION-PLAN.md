# AEGIS NIDS Windows — Project Completion Plan

**Purpose:** turn the remaining work into a dependency-ordered, evidence-based completion path across the runtime, sensors, control surfaces, dashboard, packaging and release.

**Canonical project phase plan.** This document owns project phase numbering. The latest records/source snapshot is recorded in [`AI-START-HERE.md`](AI-START-HERE.md) and must be refreshed when the current state changes. Earlier progress notes below are dated snapshots, not live status; treat any note whose source/records HEAD differs from `git rev-parse HEAD` as historical context.

**Live disposition:** read [`AI-START-HERE.md`](AI-START-HERE.md), [`PHASE-1-CLOSEOUT.md`](PHASE-1-CLOSEOUT.md), [`../analysis/current-head/PHASE-1-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-1-CLOSEOUT-20261210.md), [`../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md), [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md), and [`OWNER-ACTIONS.md`](OWNER-ACTIONS.md), then record `git rev-parse HEAD` and run `python tools/truth.py verify`. At current source `cce04ce` (repo-only during the soak window; the window qualifies bc213cc), Phase 1 census is PASS, Phase 2 repository integrity/file-sink proof is PASS at E2/E3, and Phase 3–5 repository/source/API proof is recorded at historical source levels. Phase 6's Windows E5 qualification window EXECUTED (E5-01..E5-17 PASS — signed driver install/load/unload, canonical bundle deploy, ingress proofs, golden path; E5-18/19/21 remain NOT_PROVEN); see `../analysis/current-head/PATCH-PHASE-6-E5-WINDOWS-20261211.md`. Phase 7's `release_signature` gate is PASS via the owner-delegated ed25519 signature over the bc213cc bundle. Phase 8: window `e5-soak-20261211` was VOIDED 2026-12-12 (host reboot 06:29:43 restarted the daemon mid-window; guard latched FAIL honestly; see `../analysis/current-head/SOAK-VOID-REBOOT-20261212.md`). The window qualified nothing (no software verdict is possible across a reboot); the next owner action is a fresh deploy from `cce04ce` and a new soak window (reboots suspended). Release is **NOT SHIPPABLE**; `soak_24h` is OPEN with no armed window. This plan is roadmap context, not evidence or permission to change the host.

## Historical progress snapshots — not live phase status

All dated progress paragraphs below are retained as historical context. Their recorded source/records identities do not represent live phase status; consult the live handoff and ledger above.

**Records/build source at this update:** records baseline `3bd3afad799c2dcbd7ebf64e3021ae2adccab6d6`; repository build source `81b7a3e1968a3a9a1b15466322f6ee10f2e95a83`. `python tools/rebuild_truth.py` = `TRUTH_VALID` after the Shield records rebaseline. `EVENT-IDENTITY-001` is implemented at focused E2: Zig queue assigns runtime event IDs; alert/evidence/forensic export and CLI/dashboard readers use the process-qualified key. `issue #58` remains open until wider source-to-operator integration evidence is gathered. Phase 1 component census and UI matrix remain OPEN; `BRIDGE-TRUTH-001` separates the optional IPC sidecar from support-only C++ adapters, and `DASHBOARD-CENSUS-001` separates the egui GUI, Flask web console, and terminal CLI view; Windows DLL loading and native dashboard workflow remain NOT_PROVEN. `MOUTH-TRUTH-001` corrects Mouth to an optional Plane E presenter with read-only `system.health`, a local health projection contract, and labeled log fallback; `aegisctl` is now explicitly inventoried. The CLI/web/native/Mouth/TypeScript screen-to-command/API-to-runtime matrix is recorded in `docs/OPERATOR-SURFACE-MATRIX.md`, with source/map regression at E2. The old runtime component matrix has been replaced with a map-backed inventory and pinned against omissions at E2. Stop-line doc issue #61 was reconciled at E2: active operator guides match current source, IPS-era plans are marked historical, and `OWNER-ACTIONS.md` separates authorized repository work from the protected host/soak boundary. Phase 1 remains OPEN: operator workflow/pipe security, complete dependency and failure edges, driver reachability and lifecycle proof still need qualification. `SHIELD-TRUTH-001` resolves the load-vs-consume mismatch at E2: daemon may load/probe the optional DLL, but no production flow consumes its verdict (`shield_loaded` is provider availability; `payload_screening=false`). `BRIDGE-ABI-001` aligns the optional packed Bridge Event v2 ABI at E2; the Go aggregator purge API is retired at E2 because loopback does not authenticate callers. Aggregator retention remains internal. `SCOPE.md` and `release-status.json` distinguish repository source `81b7a3e` from the active soak candidate `a03cc3f`; the soak applies only to that deployed bundle. STOP-THE-LINE documentation conflict #49 has been reconciled in `TRUTH-CONTEXT-001/002`; its stale-context scope is closed after the final records commit. The release remains **NOT SHIPPABLE**: `release_signature` and `soak_24h` are still open, and final soak remains the last stage. The user-edited soak/T20 records are preserved and remain outside this patch.

**Historical Phase 1 update (source `81b7a3e`; records commits `97a13d8` and `9560e95`):** `POLICY-IR-TRUTH-001-E2` corrected CONTRACT-05: TypeScript exports Policy IR text offline; an operator may place it in config; Zig optionally loads a verification mirror for read-only simulation; the runtime PolicySet is separate and Rust PEP has no direct TS artifact edge. Dashboard routes are now explicit in FLOW_MAP. MAP-006 passes 19/19, `truth.py verify` is `TRUTH_VALID`, and `doc_checker` is 23/23. STOP-THE-LINE issue #62 is resolved; Phase 1 remains OPEN because full operator pipe/security, dependency/failure/lifecycle edges, driver reachability, and Windows qualification remain incomplete. The source/build commit remains `81b7a3e`; release stays NOT SHIPPABLE, and soak remains last.

## 1. What “complete” means

Completion means the declared product scope works as one coherent, observable Windows detection system; every production and support component has an explicit role and dependency; the main event and operator flows cross their real boundaries; each claim has evidence at the right level; and no unresolved stop-the-line issue, stale map, undocumented authority or release gate is hidden.

The product scope currently locked in [`SCOPE.md`](SCOPE.md) is **detection-only / observe-only**. “Complete” does not mean enabling prevention or claiming IPS behavior. Rust PEP is detection/evidence authority only; no component currently authorizes host effects. The CLI, dashboard, Brain, Mouth, Bridge, Shield and Nose must reflect this authority exactly.

## 2. Dependency spine

Treat this as the project’s central acceptance path. Each edge needs a named contract, failure behavior, telemetry and evidence; component presence or a green isolated test does not prove the edge.

```text
Windows/Npcap + host telemetry
          ↓
Go Nose / native adapters → named pipe / C ABI → Zig core + event queue
          ↓                                      ↓
     source identity + validation → flow → detection → correlation → incident
                                                        ↓
                                             observe-only policy / Rust PEP
                                                        ↓
                                               evidence receipt (no host effect)
                                                        ↓
                              durable forensics / verify / search / replay / export
                                                        ↓
                          CLI + web/native dashboard + Brain advisory + Mouth/Bridge
                                                        ↓
                                health, lifecycle, packaging, upgrade, rollback
                                                        ↓
                                Windows qualification → signed release → soak
```

The current [`FLOW_MAP.json`](../FLOW_MAP.json), [`SYSTEM_MAP.json`](../SYSTEM_MAP.json), [`AUTHORITY_MAP.json`](../AUTHORITY_MAP.json) and [`CONTRACT_MAP.json`](../CONTRACT_MAP.json) are the machine-readable baseline. Rebuild/re-verify them after every source patch. Reconcile each named component against its reachable runtime path; do not infer production wiring from a crate, directory, legacy file, dashboard screen or test alone.

## 3. Current position and constraints

| Area | Current evidence-based position | Completion implication |
|---|---|---|
| Truth and source identity | Runtime status correction at `057d199`; Shield contract at `6950fbe`; Mouth contract at `81b7a3e`; `python tools/rebuild_truth.py` reports `TRUTH_VALID`. | Preserve ADR-0008 distinction between records tip and build source. |
| Release gates | T20 audit: component audit 66/66, clean-host gate PASS, evidence debt PASS; signature and soak OPEN. | Close only with current-source artifacts accepted by `final_audit.py`; do not reuse old release/soak records. |
| Soak | One current-source 24 h window IN_PROGRESS at budgets 0/0. | No service/driver restart, binary swap or source deploy during the window. Record PASS/FAIL/VOID from real artifacts. |
| Scope/authority | Detection-only; host effect disabled. | Keep all interfaces and status labels truthful; prevention is a separate scope and architecture decision. |
| Historical evidence | Prior source records remain useful background but do not transfer automatically. | Every proof must identify the build source and artifact digest it covers. |
| Event identity | Issue [#58](https://github.com/Supertee003/NIDs_Windows/issues/58): FIM/Registry leave IDs unset, independent producers use overlapping counters, and persisted projections join on a bare ID. ADR-0016 defines the runtime-scoped identity contract. | Implement and verify the end-to-end event-key flow; close #58 only after queue, persistence, CLI, Mouth and dashboards agree. |
| Existing plans | [`PATH-TO-COMPLETE.md`](PATH-TO-COMPLETE.md), [`OWNER-ACTIONS.md`](OWNER-ACTIONS.md), and disposition records contain current operational constraints. | This roadmap adds the whole-system dependency sequence; those records remain authoritative for live host actions and exact release gates. |

## 4. Ordered completion phases

Do not start a later implementation phase until its predecessor exit gate passes. Phase 0 is a protective operating guardrail, not a serial development gate: repository-only work may proceed while the already-running candidate is preserved. Phases 1–7 prepare and qualify a release; Phase 8 is its final soak and release gate close. Phase 9 is post-release operational readiness and is outside the gate for declaring that release complete. STOP-THE-LINE findings take priority over the schedule. The owner authorized project work; every source change still follows the vertical slice and patch transaction declared by `AGENTS.md`, while host actions remain subject to the active soak constraints.

### Phase 0 — Protect the currently running candidate

**Goal:** preserve the already deployed `a03cc3f` artifact and its running window while development proceeds in the repository. The currently armed run remains tied to that exact build; it is not the project's final soak after later source changes.

1. Leave the host, runtime binaries, service, drivers and scheduled monitor untouched until the existing window closes.
2. Do not install any later build or run service/driver-touching qualification while this window is active.
3. When this run ends, consume the actual artifacts. Validate elapsed time, empty problem list, counter deltas, process generation and binary hashes against its arm-time baseline; record PASS, FAIL or VOID exactly for `a03cc3f`.
4. Continue the source and integration phases below against the repository. A new source commit makes the old soak historical for release purposes.

**Exit gate:** the deployed candidate remains unchanged until the currently armed window ends and its result is honestly recorded. This gate does not close the final release board.

### Phase 1 — Reconcile the full component and dependency census

**Goal:** prove that every planned name is either production-wired, optional/support, test-only, quarantined, or explicitly retired.

Inventory the following as one graph, not a set of folders:

- **Runtime:** Zig core, daemon/supervisor, event fabric/queue, flow/detection/correlation/incident/forensics, health and lifecycle.
- **Acquisition:** Go Nose, Npcap selector, capture lifecycle, producer identity, pipe writer/reader, ETW, FIM/minifilter, Registry and WFP telemetry adapters.
- **Security and contracts:** Rust PEP, cryptography/trust, policy representation, event schemas/codecs, C ABI, PEP ABI, pipe/control protocol, error/status vocabularies.
- **Intelligence:** AEGIS Brain, RAG/analytics, optional Cython acceleration and the exact advisory request/response boundary.
- **Control and UX:** `aegisctl` CLI, web dashboard, `aegis_dashboard` native crate, Mouth, Bridge, Shield, configuration, logs, alerts, incidents and operator workflows.
- **Delivery:** CMake/native helpers, WDK drivers, installer, service lifecycle, manifests, upgrades, rollback, uninstall, CI and release tooling.

For each component record: canonical entrypoint, build artifact, runtime owner, upstream/downstream edges, contract/version, lifecycle, failure mode, security boundary, tests, evidence level, platform constraints, and whether it is in v1.1 scope. Resolve duplicate-looking implementations and legacy surfaces by reachability evidence. For dashboard, write a screen-to-command/API-to-runtime matrix and mark each action read-only, advisory, or mutating; current product policy should keep unsupported host mutations unavailable.

**Exit gate:** maps and a human-readable component ledger agree; every edge has a contract and owner; all unconnected/duplicate authority edges are classified with an accepted disposition; no contradictory architecture claim remains.

**Phase 1 boundary:** this is an inventory and contract-ownership gate. It must record runtime reachability and lifecycle/failure expectations, and must label missing Windows/runtime proof with an owner and the later phase that will produce it. It does not claim or require E5 qualification itself; Windows qualification is Phase 6. Do not leave an edge unclassified merely because its host proof is deferred.

### Phase 2 — Forensic integrity vertical slice (FOR-001/002/003)

**Goal:** prove event-to-evidence integrity through the actual persistence and operator retrieval paths.

Follow [ADR-0016](adr/0016-runtime-event-identity.md) for runtime-scoped identity. Trace one canonical event through identity admission, detection/incident linkage, receipt creation, sequence/hash/CRC, persistence, restart/read, verification, replay/audit and CLI/dashboard retrieval. Verify bounded storage/rotation, corruption handling, retention, export/import and privacy/redaction behavior. Close every boundary where an API reports success without doing the named operation.

**Exit gate:** deterministic end-to-end forensic slice passes at its claimed E-level; malformed/tampered/truncated inputs fail closed; records link event, source identity, policy digest/version, runtime generation and evidence trace; CLI and dashboard show matching source data and honest truncation/retention state.

### Phase 3 — Multi-language integration (FFI-001/002/003/004)

**Goal:** make all cross-language and IPC edges explicit and mechanically compatible.

1. Freeze/version canonical event, Nose pipe, native adapter C ABI, PEP ABI, control protocol, Brain advisory protocol and any Mouth/Bridge/Shield surface contracts.
2. Pin byte size, offsets, alignment, endianness, enum values, ownership/lifetime, timeout, cancellation and error mapping on both sides of each edge.
3. Use shared golden vectors where schemas cross languages; update every codec and vectors in one transaction for any wire change.
4. Validate DLL exports/loading and error paths with a real ABI harness on Windows; test reconnect, duplicate/replay identity and shutdown races.
5. Keep Rust PEP detection-only: the output is evidence, not a host-effect receipt.

**Exit gate:** all declared ABIs and transports pass cross-language vectors and Windows component integration; no mismatch, silent drop, ambiguous authority or unsupported fallback remains.

**FFI-004 boundary disposition:** FFI-004 is retained as a legacy Phase 3 workstream label for the TypeScript policy artifact route. Its current flow is `POLICY-IR-OPTIONAL-001`: TypeScript exports JSON, an operator places the optional artifact, and Zig may load a read-only mirror. This is not a direct FFI, does not replace the runtime PolicySet, and does not by itself prove production policy integration or Windows E5.

### Phase 4 — Reliability, security and lifecycle closure

**Goal:** make failures bounded, attributable and recoverable across the full graph.

Cover queue saturation and loss accounting; sensor disconnect/reconnect; driver/service recovery; process shutdown and worker joins; config/policy reload; resource limits; clocks and identity; permissions and client authentication; safe defaults; secret handling; dependency/package integrity; and rollback/restore. Exercise fail-closed behavior for malformed input, missing components, timeout, partial writes, stale identities and storage failure. Record recovery states instead of presenting stale READY state.

**Exit gate:** each failure class has a testable invariant and recovery path; no unresolved STOP-THE-LINE issue; clean lifecycle and security boundary evidence at the level the claim requires.

### Phase 5 — Complete operator surfaces and dashboard

**Goal:** make CLI, web dashboard, native dashboard, Brain and Mouth views consistent with runtime truth.

For each surface, define supported workflows: install/preflight, health/diagnose, component status, capture/source status, rules/policy status, alert and incident review, forensic search/verify/export, configuration validation, logs and troubleshooting. Show freshness timestamp, source/build identity, degraded/unknown state, drop counters and permission errors. Every command/action must map to a documented API or CLI contract and have an authorization classification. Ensure keyboard/accessibility, empty/error/loading states, bounded log/alert views and no stale cached health masquerading as current state.

**Exit gate:** every in-scope operator workflow is demonstrable end-to-end; CLI and dashboards agree on canonical status; unsupported actions are absent or explicitly disabled; UI tests assert behavior and data provenance rather than screenshots alone.

### Phase 6 — Verification and Windows qualification (VER-001/002/003/004)

**Goal:** prove the integrated product at honest evidence levels on the supported Windows matrix.

Run component tests, cross-language contracts, golden path, fault/recovery scenarios, clean-user/permission negatives, install/upgrade/rollback/uninstall, and sensor qualification. Exercise detection positive and negative controls through the real production ingress; measure attribution, duplicate/loss counters, coverage limitations and cleanup. Separate host telemetry from network detection, and keep all claims bound to source hash, binary digest, OS/build, privileges, commands and raw artifacts.

Use an authorized Windows host window where service/driver/capture changes are necessary. Do not count old-source E5/E6 records as current. Do not claim full matrix coverage from a narrow canary.

**Exit gate:** required E2–E5 rows pass for each declared capability and supported OS row; host-only gates are independently evidenced; deferred/NOT_PROVEN items have explicit scope decisions and owners.

### Phase 7 — Release engineering preparation (REL-001/002/003/004)

**Goal:** produce and verify one reproducible release candidate from the qualified source before starting the final soak.

Bind source commit, toolchain, dependencies, build commands, artifacts and hashes into the manifest/SBOM/provenance; package only canonical runtime artifacts; sign with owner-held trust material outside the repo; verify clean install, upgrade, rollback and uninstall; verify signatures and hashes from a fresh checkout. Keep signed-driver/HLK/catalog and E7 claims separate unless their own artifacts exist.

**Exit gate:** all pre-soak release gates pass; every shipped byte matches the signed manifest; install/rollback evidence is current; CI is green; maps and docs are current; tree is clean; scope and limitations are accurate. The final soak is deliberately still open.

### Phase 8 — Final soak and release gate close

**Goal:** make the 24-hour soak the final operational qualification on the exact signed, installed candidate after all source changes, host qualification and release checks are complete.

1. Confirm the previous run is closed and its evidence is recorded; it must not overlap or conflict with the new window.
2. Arm exactly one approved monitor/finalizer for the final signed bundle. Record baseline hashes, process generation, counters and exact gate budgets before the clock starts.
3. Leave the host and candidate untouched for the full required duration. Any invalidating event produces an honest FAIL/VOID and requires a fresh run.
4. Consume real artifacts, verify hashes/counter deltas and finalize `soak_24h` without changing thresholds or reusing older evidence.
5. Run the final read-only release audit and truth checks, then record the final disposition and handoff.

**Exit gate:** the final candidate's soak passes with the required duration and zero budget violations, its artifact hashes match the signed installed bundle, and the canonical audit reports all release gates PASS. If any condition fails, the release remains NOT SHIPPABLE and the soak is repeated after the cause is fixed.

### Phase 9 — Post-release operational readiness (after release completion)

This phase follows a completed Phase 8 release gate. It is operational follow-through, not a prerequisite for declaring the release complete.

**Goal:** hand over a maintainable product rather than a one-time build.

Publish operator runbooks, incident response, support bundle/export, backup/recovery and upgrade policy; define version/support matrix and deprecation process; document known limitations and escalation; establish repeatable qualification and release cadence. Track any out-of-scope feature (including prevention) as a separate design decision with threat model, authority model and new gates.

**Exit gate:** a new operator can install, validate health, inspect a detection, verify its forensic evidence, recover from a documented failure, upgrade/rollback and identify support boundaries using the shipped documentation.

## 5. Per-slice checklist

Before source work, declare all `PATCH-ID`, `FLOW-ID`, target head/files/symbols, scope, contract/ABI/authority/state/test/evidence impact. Then:

1. Capture the pre-change truth snapshot and source-vs-records heads.
2. State the old flow, intended flow and invariant.
3. Implement one vertical slice; avoid unrelated cleanup.
4. Run only the verification needed by that slice and report its exact evidence level. Do not inflate E2 into Windows proof.
5. Rebuild affected truth maps and update evidence/status after the patch.
6. Record final head, changed files, build/test/Windows results, evidence artifacts, rollback, risks, blockers and completion gate.
7. Recheck working tree ownership before staging; never overwrite user changes.

## 6. Completion dashboard (project tracking fields)

Track each item in one table or issue ledger with these columns:

`ID | flow | component/edge | current state | blocker/owner | patch transaction | acceptance evidence | evidence level | source hash | status`.

Use only `NOT_STARTED`, `IN_PROGRESS`, `BLOCKED`, `PASS`, `NOT_PROVEN`, `ACCEPTED_LIMITATION`. A documentation disposition cannot promote a runtime claim. The dashboard should derive its overall state from the release gates and blocking flow rows, not a manually maintained percentage.

## 7. Immediate sequence

1. Preserve the currently running candidate; do not install or test a different build on the host during its active window.
2. Reconcile the component/edge census, especially Mouth, Bridge, Shield and every dashboard implementation, against runtime reachability and authority maps.
3. Execute the mandated source order: forensic integrity → multi-language integration → verification → release engineering. Reliability and operator-surface work are part of the relevant slices and gates.
4. Perform Windows host qualification and release packaging/signing before the final soak.
5. Run the final soak only as Phase 8, against the exact final signed candidate; close the release gate from real artifacts.
6. At each gate, refresh this plan’s status from artifacts; do not mark an item complete based on intention, folder presence or historical evidence.

## 8. Source register

- `AGENTS.md` — required execution order, source-truth hierarchy, patch transaction and evidence levels.
- `AI_CONTEXT.md`, `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json` — machine-readable architecture, flows, authority, contracts and evidence.
- `docs/SCOPE.md` — release scope and authority boundary.
- `docs/PATH-TO-COMPLETE.md`, `docs/OWNER-ACTIONS.md` — current release blockers, live soak and owner inputs.
- `analysis/current-head/SOAK-WINDOW-20261208.md` — active soak evidence and invalidation conditions.
- `docs/gates/T20_100pct_audit.md` and `release/release-status.json` — current release gate board; verify with the canonical audit before acting.
- `analysis/current-head/AEGIS-001-020-DISPOSITION-20261128.md` — completeness checklist with PARTIAL items explicitly distinguished from DONE.
- Older reports are context only unless their source commit matches the build source under review.


**Current source update (2026-12-09):** source commit `5801f553a6cf5296848c8e1eb8d89c9d346733ad` (`WFP-STALE-BLOCK-001`) removes provider-owned persistent WFP block filters at startup instead of adopting them; targeted E2 security/MAP-006 checks passed 23/23. WDK tools were not available locally, and no driver or host action was performed, so Windows compile/load qualification remains NOT_PROVEN. The rebaselined inventory now separates `wfp_kernel_driver` and `minifilter_driver` from user-mode C adapters, adds their telemetry/lifecycle flows and CONTRACT-09/10, and includes the minifilter driver in build truth. Phase 1 remains OPEN with #50 minifilter unload/client-port issues unresolved.

## Current-head progress — before minifilter port fix

**Build source:** `5801f553a6cf5296848c8e1eb8d89c9d346733ad`; read the current records HEAD with `git rev-parse HEAD`. `POLICY-IR-TRUTH-001` resolved issue #62 at E2. `WFP-STALE-BLOCK-001` deletes persisted provider-owned block filters during WFP startup; MAP-006/detection-only regression passes 24/24, with no WDK build or host load claim. `KERNEL-MANIFEST-TRUTH-001` fixes `tools/create_manifest.py` so WFP/minifilter kernel drivers and both Zig telemetry readers survive truth regeneration as explicit non-golden-path modules. `SYSTEM_MAP`, `FLOW_MAP`, `AUTHORITY_MAP`, `CONTRACT_MAP`, `build_truth`, `runtime_manifest`, component matrix and kernel lifecycle page now inventory those drivers, their telemetry paths and the open minifilter teardown risk. `truth.py verify` and `check_summary.py` must pass after this records rebaseline; `doc_checker` is 23/23. Phase 1 remains OPEN: issue #47/#50 minifilter rundown/client-port items are unresolved, and current-source WDK/Windows qualification is NOT_PROVEN. Release stays NOT SHIPPABLE; the active `a03cc3f` soak and user-owned T20 edits remain untouched; the final soak remains last.

## Current-head progress — latest 2026-12-09 snapshot

**Build source:** `3557b83b6c7c8aec504a24fb2b0083afeab3d2b1`. `MINIFILTER-PORT-001` corrects the actual client-port defect: DisconnectNotify calls `FltCloseClientPort`, while unload closes only the server port; MAP-006 pins both API roles and the teardown order. Microsoft documents that process callback removal waits for in-flight callbacks and that Filter Manager unregisters callbacks/tears down instances; the source order removes the process callback, unregisters the filter, then destroys the ring. Focused source/map checks pass 25/25, but WDK compile and Windows load/unload remain NOT_PROVEN. `WFP-STALE-BLOCK-001` and `KERNEL-MANIFEST-TRUTH-001` remain in the current source inventory. Issue #50 remains open for kernel qualification/signing; Phase 1 remains OPEN, release is NOT SHIPPABLE, the existing soak/T20 user edits remain preserved, and final soak remains last.

## Current-head progress — Brain contract slice (2026-12-09)

**Build source:** `3557b83b6c7c8aec504a24fb2b0083afeab3d2b1`. `BRAIN-SEVERITY-001` found that `brain/windows_brain.py` emitted numeric severity 0–3 while `src/core/nids_capture.zig` accepted string labels only; the admitted Brain event could therefore retain its default severity. The producer now serializes the shared Low/Medium/High/Critical vocabulary, CONTRACT-11 records both optional asymmetric Brain transports and their authority/limits, and one shared vector is consumed by Python and Zig tests. Python/MAP-006 targeted checks pass 33/33; `zig build test` exits 0. This is E2 source proof only: no Windows pipe E5, no acknowledgement proof, and the Brain wire remains unversioned/permissive. The phase-1 edge census and issue #50 kernel qualification remain OPEN. Phases 2–7 remain gated by Phase 1; release is NOT SHIPPABLE; soak remains last.


**Current source update (2026-12-09):** build source `61cb0a84a150203cd00d4ed8558a48f609b76b7e` adds `shared/abi/etw_native_abi.md` as CONTRACT-12 and corrects FFI-002's contract reference. The contract records x64 structure layout/offsets, callback lifetime, TLV tags, error semantics and ownership boundaries; focused contract/map E2 checks pass 27/27. No native C helper build or Windows E5 qualification is claimed. Phase 1 remains OPEN; Phases 2–7 remain gated until their predecessor gates pass. Release remains NOT SHIPPABLE; signature and soak remain OPEN, with soak last.

**Current source update (2026-12-09):** source `d59ee22ef2c4cc387f0e631652e1e193395da54c` isolates ETW process, file, and registry records on their existing per-source bounded queue lanes (`ETW-INGRESS-QUOTA-001`). Full `zig build test` exits 0; E2 only, with Windows ETW/load qualification NOT_PROVEN. Phase 1 remains OPEN; Phases 2–7 remain gated.

**Current source update (2026-12-09):** source `8396bf01c312378a717000d891c989d40b4594ef` completes the ETW routed-lane pacing seam: pacing and storm pressure now use aggregate occupancy across all EventSource lanes used by ETW, including shared FIM/Registry producer occupancy; waits remain capped at 5 ms. `zig build test` exits 0 (E2). No Windows ETW/driver E5 is claimed.

**Phase gate record (2026-12-09, source `b3a08d0afd62a89420ddc828e2f7091a63265627`):** Phase 1 census gate PASS; Phases 2–5 PASS at their claimed source levels; Phase 6 partial (all user-mode components and both WDK drivers compile on this host, no load/install/E5); Phase 7 BLOCKED on owner-held signing material; Phase 8 last; Phase 9 after release. The same source bumps CONTRACT-11 to v2 (explicit `v`, strict refusal, shared vectors). See [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md). Phase 1 is no longer OPEN; the open kernel items are #50 (signed load/unload) and #65 (browser proof).

**Phase gate update (2026-12-11, source `bc213cce3a7a033585d4d52ead690e4c8847673b`, records `d73c72c`):** Phase 6 Windows E5 qualification window EXECUTED with the lab test-signing chain — see [`PATCH-PHASE-6-E5-WINDOWS-20261211.md`](../analysis/current-head/PATCH-PHASE-6-E5-WINDOWS-20261211.md). Current-source signed drivers installed, loaded and unloaded cleanly (WFP unload ordering contract discovered and recorded), canonical bundle deployed with fail-closed manifest verification, sensor ingress (ETW/FIM/WFP/Nose) proven observe-only with zero loss, golden path and forensic chain verified live, permission negatives honest, sensor reconnect ≤10 s, lifecycle cycles bounded (exit ~4.6 s ×2). Remaining NOT_PROVEN: E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof (issue #65). Phase 7 remains BLOCKED on owner-held production signing; Phase 8 soak remains last. Release stays **NOT SHIPPABLE**.
