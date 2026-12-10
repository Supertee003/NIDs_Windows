# AEGIS NIDS Windows — Pro whole-system audit, Phases 0–9

**Audit date:** 2026-12-10  
**Records HEAD:** `08f7b41612574c8b352a1f6b67302135aed3ca8b`  
**Build source HEAD:** `36b9339f8a27b00633543ff62ff0a67140c2c936`  
**Branch:** `codex/project-completion`  
**Truth check:** `python tools/truth.py verify` → `TRUTH_VALID`  
**Authority boundary:** detection-only / observe-only; no production host-effect authority  
**Audit type:** read-only repository and evidence audit; no source, service, driver, scheduled task, installed bundle, or protected soak state was changed.

## Executive decision

The repository is **not release-ready**. Phase 1 is closed for the current-head census. Phase 2 is only partial because direct file-sink rotation proof is missing. Phases 3–5 have source-level records, but their principal gate record is tied to an older source and must not be promoted to the current build source. Phase 6 has compilation and selected host/install evidence, but the required current-source Windows qualification matrix is incomplete. Phase 7 is blocked by release-signature and fresh-package qualification boundaries. Phase 8 has no valid final PASS. Phase 9 is not startable as a release-close gate.

The strongest current fact is therefore:

> **Current repository status: Phase 1 PASS; Phase 2 PARTIAL/OPEN; Phases 3–5 historical or source-level only; Phase 6 PARTIAL/NOT_PROVEN for required E5 rows; Phase 7 BLOCKED/OPEN; Phase 8 NOT CLOSED; Phase 9 NOT_STARTED; release NOT SHIPPABLE.**

## Evidence and identity rules used

This audit applies the repository’s ADR-0008 distinction. Records-only commits may advance `HEAD`; they do not advance the build source. A claim is current only when its artifact identifies the current build source or explicitly states that it is historical.

The current machine maps pass the source-identity check. `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`, `build_truth.json`, and `runtime_manifest.json` all carry `36b9339`. The source paths are clean, and `36b9339` is an ancestor of records `HEAD=08f7b41`.

Evidence levels are not promoted during this audit. E2 proves repository or component behavior. E3 proves a component boundary. E4 proves system-level behavior in a controlled environment. E5 proves Windows-host behavior. E6/E7 are reserved for production simulation and release verification.

## Phase status ledger

| Phase | Current disposition | Evidence actually established | Gate blockers | Owner / next proof |
|---|---|---|---|---|
| 0 | PROTECTED OPERATING GUARDRAIL | A protected deployed candidate and an active-window rule are documented | Candidate identity is inconsistent across live records; no host action is safe until the exact protected bundle is reconciled | Owner record reconciliation; do not install, restart, unload, or swap during the protected window |
| 1 | PASS — current-head census | Maps, component census, flow/authority classification, lifecycle and operator-surface census at E2-level | Browser proof #65 and Windows qualification are correctly deferred to Phase 6 | Keep the census rebaselined after source changes |
| 2 | PARTIAL / OPEN | Integrity, tamper refusal, replay separation, privacy metadata boundary and bounded in-memory behavior at E2/E3 | Direct file-sink rotation, reopen failure, retention-cap behavior and current production-sink proof | Add deterministic file-sink rotation harness; rerun FOR-001/002/003 |
| 3 | HISTORICAL SOURCE-LEVEL PASS; CURRENT WINDOWS EDGE OPEN | Cross-language vectors and source builds were recorded; Brain protocol is v2 | DLL load/unload harness, cross-process pipe reconnect, kernel/minifilter lifecycle, ETW ABI qualification; CONTRACT-10/12/13 remain unfrozen or limited | Execute only after Phase 2 closes; bind every result to `36b9339` or a newer source |
| 4 | SOURCE-LEVEL PARTIAL / OPEN ITEMS | Fault matrix, security tests, timeout and recovery tests at E2/E4 claims in historical records | Exit wording requires no unresolved stop-line issue; #50 and #65 remain open; real disk-full, forced restart and driver recovery are not current E5 proof | Close or disposition each stop-line row with exact evidence level |
| 5 | SOURCE-LEVEL PASS; VISUAL/WORKFLOW PROOF OPEN | CLI, web route, role, CSRF and projection tests exist | No browser session or GUI workflow proof for the current source; dashboard projections have separate local/read-state paths | Browser and Windows workflow matrix under Phase 6 |
| 6 | PARTIAL / NOT_PROVEN for release qualification | User-mode and WDK builds are documented; selected install/load evidence exists for earlier bundles | No complete current-source capability×evidence matrix; load/unload/rundown, clean install, upgrade, rollback, uninstall, golden path and current-source E5 rows remain open | Owner-authorized host window after protected soak; produce raw transcripts and hashes |
| 7 | BLOCKED / OPEN | Package, manifest, SBOM and digest tooling exist; unsigned/re-keyed preparation is recorded | Owner-trusted signature scope, current-source signed manifest, clean-host package verification and install lifecycle evidence are not closed | Owner-held trust material plus fresh package verification |
| 8 | NOT CLOSED | Prior windows include failures/voids; active window records are not a final PASS | Exact signed candidate, 24 hours, zero allowed loss/shed/drop budgets, stable generation, matching hashes and final audit | Start only after Phase 7 and Phase 6 gates close |
| 9 | NOT_STARTED | Runbooks and operational documents exist | Release close has not occurred; install/recover/upgrade/rollback demonstration is incomplete | Execute after Phase 8 PASS |

## Phase 0 — protect the deployed candidate

The plan correctly treats Phase 0 as a host-protection guardrail rather than a repository development gate. Repository-only work may continue. Host actions that can change the protected candidate remain forbidden while the window is active.

The records contain an identity conflict that must be resolved before any host action:

- `AGENTS.md` names the armed candidate as `a03cc3f8f059537f259283471452b2fa59eecd34`.
- `docs/OWNER-ACTIONS.md` names the active installed bundle as `0954086`.
- `analysis/current-head/SOAK-WINDOW-20261209.md` names build source `0954086` and says the window is `IN_PROGRESS`.
- `release/release-status.json` names `b3a08d0` as `current_build_source` and `active_soak_candidate_source`.
- The phase-gate record at `b3a08d0` describes another armed window.

This is a stop-line documentation/operational identity conflict. It does not authorize a restart, redeploy, driver action, or window finalization. The safe disposition is to preserve the host and ask the owner to reconcile one exact candidate identity, signed tree, installed hashes, monitor task, baseline and evidence directory.

## Phase 1 — complete census and authority reconciliation

### What is proven

The current machine truth describes 15 components, 22 flows and 13 declared contracts. The architecture is a Zig runtime hub with Go, C/C++, Rust, Python/Cython and TypeScript spokes. Components are separated into canonical, optional, support, lab and legacy categories.

The current census correctly records:

- Go Nose as the canonical packet acquisition authority.
- Zig as the runtime, event, detection, correlation and forensic authority.
- Rust PEP as detection-only policy/evidence authority.
- C/C++ and WDK drivers as telemetry producers, not policy or host-effect authorities.
- Brain as optional advisory analytics.
- TypeScript as offline policy authoring and simulation.
- `tools/aegisctl.py` as the canonical operator client.
- Bridge, Shield, Mouth, native dashboard, web dashboard and aggregator as optional/support surfaces with explicit reachability limits.
- Direct Npcap, XDR alternatives, IPS helpers and old `core/*` names as lab, non-selected or compatibility classifications.

The current Phase 1 closeout records truth verification, focused census regressions, BPF-focused Go tests and Python contract/detection checks. It explicitly avoids claiming E5, signed packaging, browser proof, E6 or E7.

### What remains

Phase 1’s census gate is closed, but the census still carries deferred ownership rows. The remaining rows belong to later proof, not to undocumented architecture:

- Kernel driver load/unload and signing are Phase 6 work under issue #50.
- Browser-origin and Windows UI workflow proof is Phase 6 work under issue #65.
- Current-source ETW, installed-bundle and driver lifecycle proof is not inferred from map reachability.

### Phase 1 decision

**PASS at census/contract-ownership scope.** Do not describe this PASS as product qualification or release readiness.

## Phase 2 — forensic integrity vertical slice

### Current flow

The intended vertical slice is:

`event admission → runtime-scoped identity → detection/incident linkage → decision trace → forensic append → sequence/hash/CRC → persistence → read/verify → replay/audit → CLI/dashboard retrieval`

The current-head privacy patch changed the payload side artifact from raw payload bytes to a redacted `payload_manifest_v1` containing `redacted=true`, SHA-256 and byte length. This is an important boundary correction because raw packet payload retention is not the default product behavior.

### Proven rows

Current evidence covers:

- Hash-chain and CRC integrity.
- Tampered, malformed and unverified input refusal.
- Runtime-scoped identity and source-space joins.
- Pagination and partial-read behavior.
- Replay separation from live runtime processing.
- In-memory ring wrap and bounded retention.
- Metadata-only payload artifact behavior for the patched path.
- Operator contract checks and current truth-map verification.

### Open rows

The file sink remains the blocking Phase 2 item. The current record explicitly says that the in-memory ring test is not the same proof as the production file-sink branch. The missing proof must cover size and age rotation, rename ordering, reopen failure, retention cap, and safe behavior after partial or failed persistence.

The older Phase detail audit also stated that product-path redaction was absent at that earlier source. The current `36b9339` closeout records a newer privacy boundary for the payload artifact. These facts are not interchangeable. The current source-level privacy claim is the redacted-manifest path; the direct file-sink rotation claim remains open.

### Phase 2 decision

**PARTIAL / OPEN.** Phase 3 must not be started as an implementation phase until a current-source file-sink rotation harness or equivalent component proof closes the named invariant.

## Phase 3 — multi-language integration

### Current architecture

The declared cross-language boundaries are:

- Canonical Event and Nose named-pipe transport.
- Rust PEP C ABI.
- C/C++ native adapter ABI.
- Control Protocol v2 over authenticated named pipe.
- Brain advisory protocol v2.
- Bridge Event v2 advisory ABI.
- WFP telemetry ring and Rust read adapter.
- Minifilter ring and Filter Manager port.
- ETW native helper ABI.
- Flask dashboard and CLI dispatch boundary.

### Proven rows

The repository contains shared vectors and language-specific tests for the canonical event, PEP, Bridge, Brain and policy-byte boundaries. The Phase gate record documents successful Zig, Rust, CMake, Go and WDK builds at an older source checkpoint. CONTRACT-11 is now explicitly versioned with `v`, legacy handling, strict refusal and shared vectors.

### Open rows

Three integration boundaries are not ready to be frozen as release-grade contracts:

1. CONTRACT-10 is a legacy unversioned minifilter record layout with lifecycle qualification open.
2. CONTRACT-12 is a private ETW helper ABI without a public shared C header or executable Windows ABI harness.
3. CONTRACT-13 is an observed Flask/browser boundary that remains unfrozen and has an open browser qualification issue.

A successful local build is not a DLL load/call/unload proof. A vector test is not a cross-process Windows reconnect proof. These remain Phase 6-owned evidence.

### Phase 3 decision

**SOURCE-LEVEL PASS / WINDOWS INTEGRATION OPEN.** The historical gate record cannot promote this to current-source release qualification.

## Phase 4 — reliability, security and lifecycle

### What is covered

The system has explicit failure and safety surfaces for queue saturation, pipe breaks, timeouts, disk-full modeling, driver-unloaded states, process crash, OOM, malformed input, clock skew, permissions, caller roles, replay/freshness, safe defaults and detection-only authority.

The control plane has a single active v2 route with token-derived caller context, role-specific authorization, freshness checks and a process-local replay ring. The maps correctly state that process-local replay state resets on restart and is not a durable or keyed guarantee.

The product’s safety posture is coherent: the WFP block IOCTL is unsupported, Rust PEP does not authorize host effects, and action dispatch cannot claim a host effect without a validated receipt. Shield loading is provider availability, not screening activation.

### Open rows

The Phase 4 exit gate includes “no unresolved STOP-THE-LINE issue”. That condition is not met while #50 and #65 remain open. The following host behaviors also remain outside current proof:

- Forced service restart and crash attribution on the qualified bundle.
- Driver unload/reload and callback rundown.
- Real disk-full behavior against the production file sink.
- Current-source cross-process reconnection and shutdown race behavior.
- Secret/dependency-integrity proof as named acceptance rows.

### Phase 4 decision

**PARTIAL.** Source-level reliability and security controls are recorded. The full lifecycle gate is not closed.

## Phase 5 — operator surfaces and dashboard

### Surfaces in scope

The current system has one canonical CLI and several presentation clients:

- `aegisctl` terminal client and dashboard view.
- Optional Flask loopback dashboard.
- Optional native egui dashboard.
- Optional Mouth health/DEFCON presenter.
- Brain advisory output.
- Bridge and aggregator support views.

The machine maps correctly keep these surfaces from becoming state or authority owners. Runtime truth remains in Zig. Mutations go through the control protocol and its authorization.

### Proven rows

The source/test records cover route methods, capability and role metadata, CSRF-related mutation rejection, CLI error projections and operator-contract consistency. Read-only versus mutating actions are classified in the operator-surface matrix.

### Open rows

The repository lacks a current browser or GUI workflow record that demonstrates the actual rendered surface and current-source runtime identity. The dashboard contract also documents limitations: capabilities metadata is not authentication, some local views read separate log/config state, and no browser/Windows workflow qualification exists.

### Phase 5 decision

**SOURCE-LEVEL PASS / VISUAL AND WINDOWS WORKFLOW OPEN.** The source guard is useful evidence, but it does not close the browser proof.

## Phase 6 — verification and Windows qualification

### Current state

The project has documented compile and selected host/install results. The current map classifies both WDK drivers as optional and not proven. The runtime manifest explicitly says that `golden_path=true` is a source-described route, not Windows E5 proof.

The evidence records include earlier bundles with driver installation, service state and counter snapshots. They also include failed and voided soak attempts caused by host sleep and minifilter drain deficit. The drain-cadence source fix is recorded, but a failed or in-progress window is not a PASS.

### Required current-source rows still open

The Phase 6 exit gate needs a capability-by-evidence matrix bound to one exact candidate. The open categories are:

- WFP driver load, unload, restart and stale-filter cleanup.
- Minifilter client-port close, callback rundown, unregister and ring teardown.
- ETW start, stop, callback lifetime and loss accounting.
- Go Nose to Zig named-pipe reconnect and duplicate/replay identity behavior.
- Installed-bundle golden path from production ingress through detection and forensic retrieval.
- Clean-user and permission-negative cases.
- Clean-host install.
- Upgrade, rollback and uninstall.
- Current-source detection positive and negative controls.
- Current-source host telemetry attribution, duplicate counters and loss counters.
- Browser/dashboard workflow on Windows.

### Phase 6 decision

**PARTIAL / NOT_PROVEN for release qualification.** Compile evidence and install evidence are valuable, but they do not fill the current-source E5 matrix.

## Phase 7 — release engineering

### What exists

The project has build truth, runtime manifest, package tooling, SBOM generation, digest refresh, release candidate assembly and signature verification tooling. The release process distinguishes an immutable old v1.1 identity from later repository development.

### Gate and source problems

`release/release-status.json` contains a direct contradiction: its top-level `status` is `shipped`, while the same file states `current_build_source_status=repository_development_in_progress_not_requalified`, `release=NOT_SHIPPABLE`, `soak_24h=OPEN`, and `current_head_windows_e5=NOT_PROVEN`. The file also contains historical six-of-six gate data for an older immutable release and a separate current-head board. A consumer that reads only `status` can report a false shipped state.

The current evidence also contains an open signing-anchor finding. A cryptographic signature over an artifact is not enough when the key is not the recorded owner trust anchor. The current source needs a fresh release tree, a signed manifest covering that tree, owner-trusted verification, and clean-host package evidence.

### Phase 7 decision

**BLOCKED / OPEN.** The repository can prepare a candidate. It cannot declare the current source released until the owner-trusted signature and fresh package/installation verification are bound to the same source and bytes.

## Phase 8 — final soak and release close

The final soak must run after all implementation, Windows qualification, packaging and signing work. The active records show prior invalidated or failed windows. `SOAK-WINDOW-20261209.md` explicitly says `IN_PROGRESS`, not PASS, and keeps `soak_24h` open.

A valid Phase 8 PASS requires one exact signed and installed candidate, a complete required duration, no budget violations, stable process generation, matching installed hashes, verified restore and a final audit that passes the release gates. A window for an older candidate cannot qualify `36b9339`.

### Phase 8 decision

**NOT CLOSED.** No final release PASS exists for the current source.

## Phase 9 — post-release operational readiness

Runbooks and operations documents exist. The exit gate requires a new operator to install, inspect health, inspect a detection, verify evidence, recover from a documented failure, upgrade/rollback and identify support boundaries using the shipped package.

That demonstration depends on the missing Phase 6 install lifecycle rows and the Phase 7/8 release close. Documentation presence is not the same as a completed operator handoff.

### Phase 9 decision

**NOT_STARTED.** Begin after the release gate closes.

## System-flow audit

### Canonical detection flow

`Go Nose capture → CanonicalEvent → length-prefixed named pipe → Zig validation/admission → flow table → detection → correlation → threat tracking → observe-only policy → Rust PEP evidence evaluation → receipt-aware no-host-effect dispatch → decision trace → forensic ring/file sink → IDS evidence receipt → replay/verify → CLI/dashboard projections`

The flow is architecturally coherent and the authority boundary is explicit. The current proof gap is at the real Windows boundaries and the direct file-sink path, not in the existence of folder-level modules.

### Control flow

`aegisctl/browser/native UI → control protocol v2 → named pipe → token-derived caller context → command authorization → state mutation where allowed → postcondition → audit`

The source controls are present. The browser and installed-Windows workflow are not yet proven at the required level.

### Host telemetry flow

`ETW/FIM/Registry/WFP/minifilter → native or kernel transport → Zig adapter → EventQueue → health/loss counters → evidence-only processing`

The maps correctly separate telemetry from enforcement. The missing proof is lifecycle and loss behavior under a current-source Windows qualification run.

### Brain advisory flow

`Zig detection offer → optional Python Brain → optional admin-only sensor return → Zig admission as advisory event`

The flow is explicitly advisory. It does not bypass policy or create host effects. Cross-process Windows proof and acknowledgement/delivery semantics remain limited by CONTRACT-11.

## Contract and authority findings

The authority model has one runtime authority, one retained PEP authority and one canonical acquisition path. The following invariants are correctly pinned:

- No second production runtime.
- No second Canonical Event schema.
- No second policy authority.
- No host-effect authority.
- No UI-owned authoritative state.
- No Shield PEP resurrection.
- No aggregator-produced Canonical Event.
- No promotion of lab-only Npcap, IPS or XDR alternatives into the production path.

The contract debt that blocks release is concentrated in Windows and presentation edges. Minifilter records are unversioned. ETW uses a private helper ABI without a public shared header. The Flask/browser boundary is unfrozen and still has an open browser issue. Brain has no end-to-end acknowledgement and depends on admin ACLs for the sensor pipe.

## Stop-line findings

### 1. Release status contradiction

`release/release-status.json` says `status=shipped` while its current-board fields say `NOT_SHIPPABLE`. This can cause an automated or human consumer to report a false release state. The fix must be a declared records patch with a source-of-truth decision, not an informal interpretation.

### 2. Protected soak identity contradiction

The protected candidate is named differently in `AGENTS.md`, `OWNER-ACTIONS.md`, `SOAK-WINDOW-20261209.md` and `release-status.json`. This makes host action unsafe until the owner reconciles the exact candidate. No host operation is recommended in this audit.

### 3. Historical evidence contamination risk

The repository contains many valid historical records with older source hashes. They remain useful as history, but the audit and release tooling must prevent them from being read as current proof. Current closeouts already do this in several places; the release-status top-level field still undermines that boundary.

## Ordered work plan

### Work item A — close Phase 2 without touching the host

Declare one patch transaction for the file sink. Build a deterministic test harness using a temporary directory. Prove size trigger, age trigger, rename ordering, reopen failure, retention cap, partial-write behavior and recovery state. Run the focused forensic suite and `python tools/truth.py verify`. Record E2/E3 only.

### Work item B — reconcile records-only status fields

After the owner confirms the protected candidate identity, update the records that conflict with the confirmed identity. Make `release/release-status.json` expose one unambiguous current status. Preserve historical release identity fields under an explicit historical namespace. Add a regression test that rejects `status=shipped` when `current_build_source_status` says not requalified or when `soak_24h` is open.

### Work item C — refresh current Phase 3–5 ledger

After Phase 2 closes, re-run the relevant source-level contract, reliability and operator suites against `36b9339` or the new source. Do not reuse the 2026-12-09 gate as a current PASS. Record the exact source and evidence level for every row.

### Work item D — produce the Phase 6 capability matrix

Use one owner-authorized host window after the protected soak is closed. Bind every row to source hash, installed artifact hashes, OS/build, privilege, command, raw transcript and cleanup result. Include negative controls and explicit `NOT_PROVEN` rows.

### Work item E — make one release candidate

Only after Phase 6 rows close, build from one source, generate one manifest and SBOM, sign with the recorded owner anchor, verify from a fresh checkout, and perform clean install/upgrade/rollback/uninstall checks. Do not start the final soak before this candidate is fixed.

### Work item F — run Phase 8 once, then start Phase 9

Arm one exact signed candidate. Leave the host untouched for the required duration. Finalize only from raw artifacts. Then perform the Phase 9 operator handoff against the shipped package.

## Completion verdict

The system design is now understandable and the Phase 1 census is materially better than an inventory of folders. The runtime, authority and evidence boundaries are explicit. The product is still not usable as a release because the remaining work is concentrated in proof that only a real file-sink test, Windows qualification window, owner-trusted signature and final soak can provide.

**Final audit verdict: NOT SHIPPABLE.**
