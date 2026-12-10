# Pro audit rebaseline closeout — 2026-12-10

**PATCH-ID:** `VER-WDK-DISCOVERY-001` + `TRUTH-REBASELINE-002`
**FLOW-ID:** WDK toolchain discovery → driver build entrypoint; source identity → maps → evidence/release status
**TARGET HEAD:** `fe3595cf3286f254e6abc57973f1b70b961c2566`
**FINAL SOURCE HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`
**Records HEAD at closeout:** `78b61d3813ad1a92326d283d4cae03d7315594cc`

## Change boundary

The WDK production and minifilter scripts previously passed a nullable `${env:ProgramFiles(x86)}` directly to `Join-Path`. On this host that variable is unset, so both scripts failed before dependency discovery. The scripts now select an existing root in this order: `ProgramFiles(x86)`, `ProgramFiles`, then `ProgramW6432`. They fail with an actionable message when none exists.

The source patch does not change driver code, ABI, service registration, signing, installation, driver loading, or host state. It only makes the canonical build scripts reach their normal dependency checks on hosts whose Windows environment exposes the toolchain through `ProgramFiles` rather than `ProgramFiles(x86)`.

The records patch re-stamped current-facing documents and machine maps to the committed source. It corrected `EVIDENCE_INDEX.json` from E2=219 to E2=220 after the file-sink rotation record was added. It changed the contradictory release-board top-level status from `shipped` to `not_shippable`, aligned the current repository source, and preserved the separate protected soak candidate `a03cc3f8f059537f259283471452b2fa59eecd34`.

## Verification

- `cargo check`: PASS.
- `cargo test --lib`: PASS, 53 passed and 1 ignored. The ignored test requires an explicitly isolated WFP provider proof.
- `zig build test`: PASS, exit code 0.
- WDK PowerShell parser check: PASS for both scripts.
- `python tools/truth.py verify`: `TRUTH_VALID` at source `78b61d3`.
- Evidence summary integrity: PASS, actual E2 count 220 and declared E2 count 220.
- Current release truth regression: PASS, 11 tests.
- The broader targeted repository set reached 78 passed and 1 failure before the active soak candidate was aligned in `docs/SCOPE.md`; the final release truth run passed after that correction.
- `git diff --check`: PASS after release JSON normalization.

The earlier whole Python run remains an audit result, not a release result: 1,669 passed, 7 failed, and 2 errors. The failures were classified as privileged loopback binding, WDK root discovery, stale source records, one service lifecycle cleanup failure, and the evidence summary count. The WDK and records causes are addressed here. The privileged and service-host rows remain host qualification work.

## Old flow and new flow

```text
Old: WDK script → Join-Path $null → terminating path error → no dependency probe
New: WDK script → choose existing Program Files root → probe VS/WDK → compile if dependencies exist
```

```text
Old: source commit changes → stale current docs/maps/release status → inconsistent truth checks
New: source commit → rebuild_truth → current-source docs/evidence/release rebaseline → truth.py verify
```

## Invariants

1. A missing or differently named Windows environment variable must produce a clear dependency error, not a null-path exception.
2. Current maps and current-facing status documents carry the last source/build commit, while historical records retain their historical identities.
3. Repository proof never closes Windows E5, signing, soak, E6, or E7 gates.
4. The product remains detection-only and observe-only. The WDK patch adds no host-effect authority.
5. The active deployed soak candidate is not replaced or requalified by repository work.

## Protected host observation

The `AegisNids` service and PID 3340 were observed still running after the failed lifecycle test. No restart, stop, driver reload, binary replacement, scheduled-task change, installation, or soak action was performed in this pass. The privileged loopback tests were not rerun.

## Phase and release disposition

Phase 1 remains PASS at census level. Phase 2 repository integrity, privacy, and file-sink rotation proof is PASS at E2/E3; Windows file-sink runtime qualification remains a Phase 6/E5 item. Phases 3–5 remain historical source-level records where their source identities differ. Phase 6 remains partial because driver load/unload, installed-bundle lifecycle, and current-source Windows E5 were not run. Phase 7 remains blocked on owner-held signing material. Phase 8 remains open. Phase 9 remains post-release work. The release is NOT SHIPPABLE.

## Rollback and remaining risk

Rollback of the source patch is commit `78b61d3` reverted as a whole, or the two WDK script edits reverted individually. The records patch can be reverted without changing the source build, but doing so would restore stale truth and the shipped/not-shippable contradiction.

Remaining risks are the owner-authorized Windows qualification window, signed kernel load/unload, service lifecycle cleanup under the correct host permissions, privileged loopback attribution, current-source soak completion, and release signing. No repository test in this closeout closes those risks.

## Completion gate

`VER-WDK-DISCOVERY-001`: repository-level PASS at E1/static verification and build-entrypoint reachability; no Windows driver build or load claim.

`TRUTH-REBASELINE-002`: PASS. Current maps, evidence count, source stamps, SCOPE, and release disposition are consistent at source `78b61d3`; `python tools/truth.py verify` is `TRUTH_VALID`.
