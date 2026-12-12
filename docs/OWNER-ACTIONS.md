# Owner action card — current work and protected host state

**Current repository build source:** `52dcbaeaea990d19ddc93772a27f3a54085a8b2b` (verify with `python tools/truth.py verify`).
**Current records tip:** read `git rev-parse HEAD` (records tip `1388f88` or later).
**Product authority:** detection-only / observe-only; no production component authorizes host effects.
**Release:** **NOT SHIPPABLE** — board **5/6 PASS**. `release_signature` **PASS** (owner-delegated ed25519 over `release/aegis-nids-windows-6.0.0-20261211_180251/SHA256SUMS`, commit-bound to `bc213cc`); `clean_host_e5` **PASS** (Phase 6 E5 window 2026-12-11: E5-01..E5-17, see [`PATCH-PHASE-6-E5-WINDOWS-20261211.md`](../analysis/current-head/PATCH-PHASE-6-E5-WINDOWS-20261211.md)); `soak_24h` **OPEN — no armed window**: `e5-soak-20261211` was VOIDED 2026-12-12 (host reboot 06:29:43 restarted the daemon mid-window; guard latched FAIL honestly). NEXT OWNER ACTION: build + deploy a fresh bundle from `cce04ce`, then arm a new soak window with Windows maintenance/reboots suspended. NOT_PROVEN rows: E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof (issue #65).
**Previous soak record:** [`SOAK-WINDOW-20261209.md`](../analysis/current-head/SOAK-WINDOW-20261209.md) — terminated/voided by owner authorization on 2026-12-11; it qualified only the installed `0954086` bundle. Closure and preservation record: [`SOAK-VOID-20261211.md`](../analysis/current-head/SOAK-VOID-20261211.md). The earlier `2026-12-08` window is also void (host sleep, 4,870 ring drops): [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md).

This is a status and boundary card, not evidence. The owner has authorized repository development. Continue the dependency-ordered work in [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md); Phase 1 is PASS at current-head census level. Phase 2 repository proof is PASS at E2/E3; Windows file-sink qualification remains open under Phase 6; see [`PHASE-2-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md). Phases 3–5 are recorded PASS only at their historical source levels in [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md). Phase 6 executed its E5 window at current source (E5-01..E5-17 PASS); Phase 7's release_signature gate is PASS via the owner-delegated ed25519 signature. Do not wait for another owner decision to make repository changes that are within the approved detection-only scope and phase gates.

The current source includes `WFP-STALE-BLOCK-001` (`5801f55`), `MINIFILTER-PORT-001` (`6bdade2`), and `BRAIN-SEVERITY-001` (`3557b83`). WFP startup clears stale provider-owned block filters; minifilter DisconnectNotify uses `FltCloseClientPort`, while server-port cleanup stays separate. These are E2 source proofs only; no host, driver, service or soak action occurred. Issue #50 remains open for signed kernel load/unload. CONTRACT-11 is now version 2 (explicit `v`, strict refusal, shared vectors) and the Phase 1 census is closed; see [`PHASE-1-CLOSEOUT.md`](PHASE-1-CLOSEOUT.md). Issue #65 keeps its browser proof open under Phase 6. Both kernel drivers and every user-mode component compile on this host, but ETW/driver load, installed-bundle and Windows E5 qualification are still NOT_PROVEN, and they are explicit Phase 6 items.

## Work proceeding now

| Work | Status | Rule |
|---|---|---|
| Phase 1 component, flow and operator-surface census | PASS | Census, lifecycle and operator matrices agree with the machine maps; residual Windows proof is owned by Phase 6 |
| Phase 2 | PARTIAL / OPEN | Integrity and privacy slice pass at E2/E3; repository file-sink rotation proof is closed; Windows runtime qualification remains open |
| Phases 3–5 | Historical PASS only | Recorded in [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md); not promoted to current source |
| Phase 6 Windows qualification | PARTIAL — E5 window EXECUTED | E5-01..E5-17 PASS at current source (`PATCH-PHASE-6-E5-WINDOWS-20261211.md`); E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof remain NOT_PROVEN |
| Phase 7 release engineering | `release_signature` PASS | Owner-delegated ed25519 over the bc213cc bundle SHA256SUMS; owner production EV signing remains a separate owner decision |
| Release engineering | OPEN | Rebuild/package/sign/qualify the final source after implementation and verification; existing signatures do not cover later source |
| Final `soak_24h` | OPEN — no armed window | `e5-soak-20261211` VOIDED by host reboot 2026-12-12 06:29:43 (daemon restarted mid-window; honest FAIL latch; no software verdict). Owner: deploy fresh bundle from `cce04ce`, arm new window, suspend reboots |

## Protected while a qualification or soak window is active

- Do not restart or replace a deployed runtime, reload drivers, change services, install binaries, alter scheduled tasks, or perform other host actions that could affect the active qualification or soak window.
- Do not edit the owner-maintained [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md) or `docs/gates/T20_100pct_audit.json` / `.md` unless the owner explicitly asks for those records to be changed.
- Preserve the exact window verdict, counter rules, artifact paths and restore result. A window result applies only to its named deployment; it does not qualify a newer repository source.

Repository-only work, tests that do not touch the host, documentation, machine maps and evidence bookkeeping may continue under the project plan. The active soak is not a reason to freeze unrelated approved repository work.

## Remaining owner-only boundary

The owner release-signing private key is outside the repository. No private key should be copied into chat or committed. If the final release requires a signature and the approved key is unavailable in the authorized environment, that specific signing step needs the owner-held credential; this does not block current repository development.

Do not claim E5/E6/E7 from current focused tests. The release stays NOT SHIPPABLE until the armed window closes with a real PASS verdict. The soak remains the last qualification stage: the voided `e5-soak-20261211` window proved nothing about the bundle (reboot mid-window); the next window must qualify a fresh deploy from `cce04ce`.

## References

- [`AGENTS.md`](../AGENTS.md) — transaction and verification requirements.
- [`SCOPE.md`](SCOPE.md) — locked product authority.
- [`SYSTEM_MAP.json`](../SYSTEM_MAP.json), [`FLOW_MAP.json`](../FLOW_MAP.json), [`AUTHORITY_MAP.json`](../AUTHORITY_MAP.json), [`CONTRACT_MAP.json`](../CONTRACT_MAP.json) — current machine truth.
- [`release-status.json`](../release/release-status.json) — release gates and source identity.
- [`START-HERE.md`](START-HERE.md) — onboarding and current verification snapshot.
