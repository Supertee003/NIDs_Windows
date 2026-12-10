# AEGIS NIDS Windows — Phase 1–9 Completion Runbook

**Runbook date:** 2026-12-11  
**Current build source:** `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`  
**Current records tip:** verify with `git rev-parse HEAD`  
**Release disposition:** `NOT_SHIPPABLE` until the owner gates below close  
**Authority:** detection-only / observe-only; no step in this runbook enables host-effect authority.

This is the dependency-ordered completion path. It distinguishes repository proof from Windows host proof and does not allow a historical signed tree or soak artifact to qualify the current source.

## Gate ledger

| Phase | Current state | What is already complete | Required close evidence | Owner / boundary |
|---|---|---|---|---|
| 1 | PASS | Current-head census, maps, authority and component classification | Keep maps truthful after each source change | Repository |
| 2 | PASS at E2/E3 | Forensic integrity/privacy and repository file-sink rotation records | Current Windows file-sink qualification remains a Phase 6 row | Repository then owner host window |
| 3 | PASS at source/vector/build level | Contract maps, ETW ABI contract, cross-language source checks and Zig build | Current Windows DLL/transport ABI harness and load evidence | Owner-authorized Windows window |
| 4 | PASS at source-level; host lifecycle open | Fail-closed source behavior, lifecycle contracts and focused tests | Service stop/start, driver lifecycle, recovery and permission negatives | Owner-authorized Windows window |
| 5 | PASS at source/API level; browser proof open | CLI/API/dashboard maps and operator contracts | Browser workflow and current-runtime screen-to-data proof | Owner-authorized browser/host window |
| 6 | PARTIAL / NOT_PROVEN | All required repository builds and focused tests | Clean-host install, current binaries, drivers, sensors, golden path, E5 matrix | Owner host window; do not overlap protected soak |
| 7 | BLOCKED | Fail-closed package assembly and verification logic | Reproducible current-source package, hashes, owner signature, install/rollback evidence | Owner signing material and host window |
| 8 | NOT STARTED for current source | Soak machinery and historical records exist | 24h exact signed installed candidate, stable hashes, zero invalidating problems | Owner final soak window |
| 9 | BLOCKED by Phase 8 | Runbook structure and support boundaries | Post-release handoff, recovery/upgrade/rollback/support proof | After Phase 8 PASS |

## Execution order

### Phase 1 — Rebaseline and preserve the census

Run the following before every later gate and after every source or records transaction:

```powershell
git rev-parse HEAD
git branch --show-current
git status --short
python tools/truth.py verify
python scripts/check_summary.py
python tools/final_audit.py --check
```

The expected source identity is `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`. Phase 1 is closed at census level when the machine maps, authority map, flow map, contract map and human-readable component matrix agree and `TRUTH_VALID` is reported.

### Phase 2 — Preserve the forensic vertical slice

The repository proof is already recorded at E2/E3. Do not promote it to Windows E5. The Phase 6 host window must additionally execute one current-source event through persistence, rotation, restart/read, verification, replay, CLI/dashboard retrieval and corruption-negative paths. Capture raw logs and hashes under a new current-source evidence directory; never overwrite historical evidence.

### Phase 3 — Qualify cross-language boundaries

Repository preparation is complete for the current source. On the authorized Windows window, build the CMake native helpers and WDK components from the exact source checkout, then run the ETW ABI harness and DLL export/load checks. Record compiler/toolchain versions, architecture, exported symbols, structure sizes/offsets, callback lifetime, stop behavior and raw harness output. A successful source test remains E2 until the Windows artifact is loaded and exercised.

### Phase 4 — Qualify lifecycle and failure recovery

After Phase 3 succeeds, test service start, health, controlled stop, repeated stop, restart, sensor reconnect, driver start/stop, missing-driver behavior, permissions, malformed input, queue pressure and rollback. The runtime must report the actual degraded reason and must not leave a stale READY state. The known runtime blocker is that `AegisNids` did not stop within 90 seconds during repository regression; this row remains open until reproduced and resolved or explicitly accepted by the owner with evidence.

### Phase 5 — Qualify operator surfaces

Run the CLI, web dashboard and native dashboard against the same current installed runtime. Verify build/source identity, freshness, degraded state, drop counters, forensic search/verify/export, alert/incident views and permission failures. Browser proof must be captured from the current source and current runtime; screenshots or historical browser records do not close this phase.

### Phase 6 — Current-source Windows qualification

Only after the protected active soak is closed or the owner explicitly opens a non-overlapping host window:

1. Freeze the checkout at `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86` and record `git status` plus hashes.
2. Build the canonical artifacts:

```powershell
zig build
cargo build --release
cmake -B build
cmake --build build --config Release
cd nose
go build -o aegis-nose.exe .
cd ..
```

3. Assemble a candidate only through the fail-closed release tool. It must refuse dirty source, missing binaries, missing drivers and collisions with an existing candidate.
4. On a clean authorized Windows host, install the exact candidate and record service, driver, DLL, runtime and source hashes.
5. Execute the declared E5 matrix: clean install, service health, ETW/FIM/Registry/WFP telemetry, Nose path, forensic file-sink rotation, control pipe, dashboard/browser workflow, malformed/permission negatives, stop/restart, uninstall and rollback.
6. Write each result with source commit, candidate digest, OS/build, privilege, command, start/end timestamps and raw artifact paths.

Do not mark Phase 6 PASS if any row is missing, if the installed runtime hash differs, or if a historical artifact is being reused.

### Phase 7 — Build, sign and verify the release candidate

After the Phase 6 matrix passes:

```powershell
python tools/release_candidate.py --assemble --commit 86b4d2aa32c8efbd4937a07b3d46e4c29029eb86
python tools/release_candidate.py --verify --dir <exact-candidate-directory>
```

The exact command-line options must be checked with `python tools/release_candidate.py --help` before execution. The owner signs the generated `SHA256SUMS` using the owner-held key outside the repository. Never copy the private key into the repository or chat. Verify the signature, manifest, SBOM, shipped file list, driver package, installer, upgrade, rollback and uninstall artifacts from a fresh checkout. Phase 7 closes only when the signed bytes and installed bytes are identical and the final audit reports no pre-soak release gate open.

### Phase 8 — Exact-candidate 24-hour soak

After Phase 7 closes, arm exactly one approved monitor against the exact signed installed candidate. Record baseline process generation, binary hashes, driver hashes, counters, queue/ring budgets, disk budgets and start time. Do not change source, binaries, services, drivers, scheduled tasks or thresholds during the window. Any runtime replacement, host sleep, generation change, unexplained counter violation or missing artifact invalidates the window and requires a fresh run.

At the end of at least 24 hours, verify raw timestamps, hashes, `problems=[]`, counter deltas, restore state and candidate identity. Then run the read-only final audit. Phase 8 closes only when `soak_24h` and all other release gates are PASS for the same signed candidate.

### Phase 9 — Post-release operational readiness

Only after Phase 8 PASS:

- publish the install, health, detection, forensic verification, recovery, upgrade, rollback and uninstall runbooks;
- publish support bundle/export and backup/recovery procedures;
- record supported Windows/build/toolchain matrix and known limitations;
- document incident escalation and deprecation policy;
- archive the exact release manifest, signature, E5 matrix and soak artifacts;
- run one operator handoff rehearsal from a fresh checkout;
- record the final release identity and post-release owner.

Phase 9 is not a substitute for Phase 8 and must not be marked complete merely because documentation exists.

## Stop conditions

Stop immediately and open a new issue if an ABI mismatch, memory/lifetime hazard, silent event loss, policy bypass, unauthorized host effect, driver contract mismatch, duplicate authority, stale evidence, source/map mismatch or build/runtime mismatch is found. Do not repair a failed gate by editing its verdict or by moving an older artifact into a current-source path.

## Current owner actions

The repository side is ready for the next authorized window. The owner must provide or authorize, in order: (1) closure of the currently protected soak or a new non-overlapping host window, (2) clean-host Phase 6 qualification of source `86b4d2a`, (3) owner-trusted signing of the verified candidate, and (4) the final 24-hour soak. No private signing material belongs in the repository.

## Completion definition

The project is complete only when Phase 1 census PASS, Phase 2 forensic gate PASS, Phase 3–5 current-source integration/operator gates PASS, Phase 6 current-source E5 PASS, Phase 7 signed package PASS, Phase 8 exact-candidate 24h soak PASS, and Phase 9 handoff PASS are all recorded against the same release lineage. Until then the honest global state remains `NOT_SHIPPABLE`.
