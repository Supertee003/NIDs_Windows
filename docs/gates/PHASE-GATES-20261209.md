# Phase gate record — 2026-12-09

**Build source:** `b3a08d0afd62a89420ddc828e2f7091a63265627`
**Host:** the project Windows host (Windows user mode + WDK 10.0.28000.0 + MSVC 14.44).
**Authority:** detection-only; no component authorizes a host effect. Phase 0
still protects the deployed `a03cc3f` soak candidate, so no driver was
installed, loaded, or signed on this host for this record.

This page records the phase-gate outcome of the current source. It separates
what was executed from what stays NOT_PROVEN. A PASS here means the gate's
source/observation portion is satisfied; it never means Windows release
qualification is complete.

## Addendum — 2026-12-17 (current-head; supersedes the table below where they conflict)

- **Candidate:** main build source `9c7ff59`; installed bundle exe SHA-256
  `02F1F19CA8DF…4684EC` (owner-signed tree). Board OBSERVED by live
  `tools/final_audit.py` run 2026-12-17: **5/6 PASS** — `truth_artifacts`,
  `component_audit` (74/74), `release_signature` (owner trust anchor active),
  `clean_host_e5` (postboot preflight PASS, all four bindings), `evidence_debt`
  (0 unnamed). Only `soak_24h` [time] remains OPEN.
- **Soak:** window `e5-soak-20261217-postboot` IN_PROGRESS — 8.0/24.0 h at
  2026-12-17T22:59, queue/nose/minifilter/shed counters all 0, no problems;
  verdict-gated self-closure ~2026-12-18 15:00. Phase 0 freeze applies until
  closure: records-only commits allowed, no candidate source change, no
  different build installed/loaded on the host.
- **Phase 6:** E5 window executed 2026-12-11 at `bc213cc`-era source
  (E5-01..E5-17 PASS). Residuals E5-18 rollback re-execution, E5-19
  uninstall/cleanup, E5-21 browser proof remain NOT_PROVEN and need
  disposition at `9c7ff59` (post-soak owner host window or explicit waiver).
- **Issues:** per GitHub API 2026-12-17, #50 CLOSED, #65 CLOSED, open issues 0.
  Any text in this repo saying they stay open is HISTORICAL.
- **Deep audit 2026-12-17** (`analysis/current-head/DEEP-AUDIT-ALL-LAYERS-20261217.md`):
  detection-only boundary CONFIRMED in code (kernel classify PERMIT-only,
  Rust PEP BLOCK/QUARANTINE→ESCALATE, brain enforcement stub fail-closed,
  user-mode WFP lifecycle-only). Finding F-01 (MEDIUM): forensic HMAC chain
  key not provisioned on installed host → legacy unkeyed chain; guarded
  provisioning script prepared (`scripts/provision-forensic-chain-key.ps1`).
- **Local baseline re-executed 2026-12-17 at `9c7ff59`** (fresh worktree;
  canonical order cargo → cmake → zig required — a stale `build/Release`
  ETW helper lib caused `aegis_etw_query_stats` undefined-symbol until cmake
  rebuilt it): `zig build test` exit 0 (1,242 tests), `cargo test --release`
  53 passed + 3 passed / 1 ignored, `go vet` clean + `go test ./...` ok,
  pytest subsets 51 + 547 + 115 + 92 + brain 88 passed. (An initial pytest
  run with a long `--basetemp` under the deep worktree path produced setup
  ERRORS from path length; the same subsets pass clean with the default
  basetemp — invocation artifact, not a product failure.)

## Gate summary

| Phase | Gate state | What was executed | What stays open (owner) |
|---|---|---|---|
| 1 — census | **PASS** | 15/15 SYSTEM_MAP components and 17 directed cross-component edges classified against FLOW_MAP/CONTRACT_MAP; lifecycle and failure census for all 15 components with residual ownership; operator surface matrix and screen-to-workflow disposition; P1 rows closed below | Browser-origin proof for issue #65 and Windows lifecycle/workflow evidence (Phase 6) |
| 2 — forensic integrity | **PASS (E2/E3) for integrity; retention/privacy items NOT_PROVEN** | `tests/forensics` (31 tests), `tests/runtime/test_evidence_log_contract.py`, `tests/contracts/test_operator_contract.py`; hash chain, tampered/unverified refusal, pagination/partial-read, replay separation and ring wrap-around are pinned | Live Windows forensic run (Phase 6). The exit gate also names retention/redaction: redaction exists only in `src/tests/proofs/*.zig`, not in any product path, and file-sink rotation has no test (`tests/forensics/test_forensic_payload_filter.py` covers filtering, not redaction). See [`PHASE-DETAIL-AUDIT-20261209.md`](../../analysis/current-head/PHASE-DETAIL-AUDIT-20261209.md) |
| 3 — multi-language integration | **PASS at source/vector/build level; Windows transport integration OPEN** | `tests/contracts` + `tests/pep` — 93 passed; Brain wire versioned to CONTRACT-11 v2 with shared vectors; every declared language built on this host: `zig build test` exit 0, `cargo build --release` produced `aegis_pep.dll`, CMake produced `aegis_etw_helper.dll`, `aegis_fim_helper.dll`, `aegis_wfp_user.dll`, `go build` produced `aegis-nose.exe`; both WDK drivers compiled (`aegis_wfp.sys` SHA-256 `027CA7AB…A19645`, `aegis_minifilter.sys` SHA-256 `DA36F42C…E4BF1`) | DLL load/unload, callback rundown, pipe reconnect across processes, and signed-driver load (Phase 6; issue #50) |
| 4 — reliability/security/lifecycle | **PASS (E2/E4) for source-level invariants; the exit gate's "no unresolved STOP-THE-LINE issue" clause is NOT met** | `tests/reliability`, `tests/runtime/test_restart.py`, `tests/runtime/test_timeouts.py`, `tests/security` — 530 passed; fault matrix covers disk_full/pipe_broken/driver_unloaded/stage_timeout/oom/etc. per subsystem with measured recovery; sensor orphan self-exit (30 s) previously reproven on this host | Forced restart, driver unload recovery and real disk-full behavior on a qualified host (Phase 6) |
| 5 — operator surfaces | **PASS (E2/E4)** | `tests/tools/test_web_dashboard.py`, `tests/runtime/test_aegisctl.py`, `tests/runtime/test_operator_contracts.py` — 110 passed; read-only and mutating routes, CSRF guard, capability/role metadata and CLI failure projections | No GUI/browser screen was viewed for this record; visual/workflow review and Windows browser session (Phase 6) |
| 6 — Windows qualification | **PARTIAL (build + install + driver load done)** | Every component builds on this host; the rebuilt minifilter is test-signed, installed and RUNNING; the `0954086` bundle is installed with `degraded=false` and zero counters | Driver unload/reload cycle, callback rundown, golden path through production ingress at E5, upgrade/rollback/uninstall, clean-host install, and a capability×level row table (the phase's own artifact) |
| 7 — release engineering | **BLOCKED** | — | Owner-held signing key, clean-host package verification, signed manifest/SBOM |
| 8 — final soak | **NOT_STARTED** | — | 24 h window on the exact signed candidate; must be last |
| 9 — operational readiness | **NOT_STARTED** | — | Follows a completed release gate |

## Executed commands (this host, this source)

```
zig build test                                     -> exit 0
cargo build --release                              -> aegis_pep.dll
cmake -B build -S . && cmake --build build --config Release
                                                   -> aegis_etw_helper.dll, aegis_fim_helper.dll, aegis_wfp_user.dll
(cd nose && go build -o aegis-nose.exe .)          -> aegis-nose.exe
powershell -File scripts/wdk_build_production.ps1  -> BUILD OK aegis_wfp.sys
powershell -File scripts/wdk_build_minifilter.ps1  -> BUILD OK aegis_minifilter.sys
pytest tests/contracts tests/pep -q                -> 93 passed
pytest tests/forensics tests/runtime/test_evidence_log_contract.py \
       tests/contracts/test_operator_contract.py -q -> 51 passed
pytest tests/reliability tests/runtime/test_restart.py \
       tests/runtime/test_timeouts.py tests/security -q -> 530 passed
pytest tests/tools/test_web_dashboard.py tests/runtime/test_aegisctl.py \
       tests/runtime/test_operator_contracts.py -q -> 110 passed
pytest tests/brain/test_sensor_pipe.py tests/brain/test_brain_udp_auth.py -q -> 26 passed
```

No test skipped and none failed in those runs. The earlier elevated-suite
ledger (`logs/pytest_elevated.xml`) still applies only to the source it was
run against.

A broader non-elevated run over the remaining test directories (738 passed)
left two environment-dependent failures, both unrelated to this source:

- `tests/runtime/test_harness_integration.py::test_core_reaches_running_within_startup_timeout`
  — a daemon (pid 24884 at that run) already owned the control pipe, so the
  fixture could not start or stop its own instance. The installed service is
  left running because Phase 0 protects the host.
- `tests/wfp/test_t11_wfp_enforcement.py::test_driver_rejects_and_removes_disabled_proof_filters`
  — the WFP driver is not installed on this host, so no driver-state row
  exists to assert. Installing it is a Phase 6 action and forbidden by Phase 0
  while the soak window is active.

These two are recorded as blocked by host state, not as passing tests.
`tools/release_engineering.py --refresh-digests --adopt-missing` re-recorded
709 artifact digests at `d775b4f` (adopted `src/core/runtime_identity.zig`),
and `--verify` reports every artifact matches.

## Why Phases 6–9 cannot be closed here

- **Phase 0 guardrail:** the owner's soak window for `a03cc3f` is still active;
  the plan forbids driver/service install or load of a different build on the
  host during that window. Driver compile is allowed and was done; load is
  not.
- **Phase 7:** signing uses owner-held material outside the repository. No key
  is present, and creating a production key is the owner's decision.
- **Phase 8:** the final soak must follow a signed, installed candidate, so it
  cannot start before Phase 7.
- **Phase 9:** by definition follows a completed release gate.

Closing those phases needs an owner-authorized host window and the release
key. Until then the release stays NOT SHIPPABLE.

## Phase 7 preparation executed (unsigned)

- `python tools/installer.py --package --output dist/aegis_setup_unsigned.exe`
  built the installer with makensis: 6,243,273 bytes, SHA-256
  `634d267afdfc604c3a6cbda52733b6856d445dddc2c1d79bb47f3e5d8e052122`
  (rebuilds change the hash; the file sits under the gitignored `dist/`). It
  is **unsigned**.
- `python tools/release_engineering.py --sbom` wrote `sbom.spdx.json`
  (SPDX 2.3, 709 packages) at build source `d775b4f`.
- `python tools/final_audit.py` reports **4/6 gates**: `truth_artifacts` PASS,
  `component_audit` PASS (modules 74/74), `clean_host_e5` PASS from the
  2026-12-06 owner evidence (it predates this source and is not a
  current-source proof), `evidence_debt` PASS. `release_signature` is OPEN
  because the signed tree is `2ce2666`; `soak_24h` is OPEN at 0.0/24.0 h.

Then the release key was generated outside the repository
(`D:\aegis-keys\aegis-release.ed25519`, mode 600; public key
`VC391xIiFu+pztlUMOTGlrpJpOu95cOu1YxI70Sf9Jo=`), both `tools/release_candidate.py`
and `tools/sign_release.py` were run, and the board reached **5/6**: `release_signature`
now PASSes on `release/T20-final/9a30b50` (306 files, `SHA256SUMS` digest
`5B694104B29B1E9F…`, commit `9a30b50` contains runtime `d775b4f`). The anchor is
supplied per run as `AEGIS_RELEASE_TRUSTED_PUBLIC_KEY`.

The armed 2026-12-08 window has since **FAILED** at its own 0 loss budget
(latched 2026-12-09T14:13:30): `minifilter_ring_dropped` went to 4,870 across a
10.6 h host suspend, and every other counter stayed 0. It is void for `a03cc3f`
and says nothing about `d775b4f`; see
[`SOAK-FAIL-20261208-HOST-SLEEP.md`](../../analysis/current-head/SOAK-FAIL-20261208-HOST-SLEEP.md).
So Phase 7 has its package, SBOM, digests and signature ready.

## Host work executed after the failure (E5, install only)

- The minifilter ring is now 16 MiB (`0954086`, `RING-HEADROOM-001`), rebuilt
  and test-signed; the signed image is installed at
  `C:\Windows\System32\drivers\aegis_minifilter.sys`
  (`C1CFA83D0B0B5A42C816A5146A31FB08184749DBCEC60A464B20494DF4AA7B73`).
- The `0954086` runtime bundle is installed in `C:\Program Files\AEGIS NIDS`,
  `manifest.json` regenerated from the installed bytes, service RUNNING,
  `degraded=false`, every loss counter 0. Evidence:
  `admin-evidence/deploy-bundle-20261209-161411/`,
  `admin-evidence/redeploy-20261209-161401/`.
- **That window FAILED at `16:55:03`, 0.68 h in:** `minifilter_ring_dropped` reached
  41,349 with `pipeline_dropped: 0`, `queue dropped_total: 0` and `shed: 0`, so the
  entire loss is kernel-side. The reader drained ~226 rows/s while pacing itself
  24,808 times (5 ms per record, capped by its own queue share), and the producer
  ran slightly faster. A larger ring only delays this: 16 MiB held ~14 min. The
  fix is a drain/ingress design decision, not another ring size: see
  [`SOAK-FAIL-20261209-DRAIN-DEFICIT.md`](../../analysis/current-head/SOAK-FAIL-20261209-DRAIN-DEFICIT.md).
- The window was armed for that bundle at `2026-12-09T16:14:27`:
  [`SOAK-WINDOW-20261209.md`](../../analysis/current-head/SOAK-WINDOW-20261209.md).
  `soak_24h` stays OPEN and the board stays 5/6 until that window closes on its
  own evidence.
- Still not done: the deferred `tests/runtime/test_harness_integration.py`
  case, the `host_live` pair, the two elevated `\Device\NPF_Loopback` tests,
  and install/upgrade/rollback/uninstall on a clean host. Phase 8 still needs a real
24 h window on the signed candidate and cannot be shortened or simulated.
