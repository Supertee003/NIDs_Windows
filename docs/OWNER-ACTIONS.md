# Owner action card — current work and protected host state

**Current repository build source:** `d775b4f4eec1636d6c0decc07f4c8e713fd1c5aa` (verify with `python tools/truth.py verify`).
**Current records tip:** read `git rev-parse HEAD`.
**Product authority:** detection-only / observe-only; no production component authorizes host effects.
**Release:** **NOT SHIPPABLE**. `release_signature`, full current-source Windows E5, and `soak_24h` remain open.
**Active soak record:** [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md) — reports `IN_PROGRESS` for the deployed `a03cc3f` candidate; it qualifies only that bundle.

This is a status and boundary card, not evidence. The owner has authorized repository development. Continue the dependency-ordered work in [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md); Phase 1 is currently OPEN. Do not wait for another owner decision to make repository changes that are within the approved detection-only scope and phase gates.

The current source includes `WFP-STALE-BLOCK-001` (`5801f55`), `MINIFILTER-PORT-001` (`6bdade2`), and `BRAIN-SEVERITY-001` (`3557b83`). WFP startup clears stale provider-owned block filters; minifilter DisconnectNotify uses `FltCloseClientPort`, while server-port cleanup stays separate. These are E2 source proofs only; no host, driver, service or soak action occurred. Issue #50 remains open for kernel qualification/signing. Phase 1 also has unversioned Brain edges and lifecycle/driver reachability census items; see [`PHASE-1-CLOSEOUT.md`](PHASE-1-CLOSEOUT.md). STOP-THE-LINE issue #65 records a source-level CSRF candidate across elevated Flask mutation routes; do not bypass the phase gate with a runtime patch. ETW native build and all driver/Windows qualification are explicit Phase 6 proof items and remain NOT_PROVEN, rather than implicit Phase 1 blockers. Current ETW routing/pacing is E2 only. Phases 2–7 remain gated by predecessor completion gates.

## Work proceeding now

| Work | Status | Rule |
|---|---|---|
| Phase 1 component, flow and operator-surface census | IN PROGRESS | Reconcile code, machine maps and current guides; mark unknown edges explicitly; do not pass Phase 1 until its exit gate is proven |
| Phases 2–7 | NOT STARTED / GATED | Begin each only after the preceding completion gate passes; record evidence at the level actually proven |
| Release engineering | OPEN | Rebuild/package/sign/qualify the final source after implementation and verification; existing signatures do not cover later source |
| Final `soak_24h` | LAST | Run only for the final qualified candidate after code, Windows qualification, packaging and signing; use a fresh approved window and unchanged acceptance rules |

## Protected while the current window is active

- Do not restart or replace the deployed runtime, reload drivers, change services, install binaries, alter scheduled tasks, or perform other host actions that could affect the armed window.
- Do not edit the owner-maintained [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md) or `docs/gates/T20_100pct_audit.json` / `.md` unless the owner explicitly asks for those records to be changed.
- Preserve the exact window verdict, counter rules, artifact paths and restore result. A window result applies only to its named deployment; it does not qualify the newer repository source.

Repository-only work, tests that do not touch the host, documentation, machine maps and evidence bookkeeping may continue under the project plan. The active soak is not a reason to freeze unrelated approved repository work.

## Remaining owner-only boundary

The owner release-signing private key is outside the repository. No private key should be copied into chat or committed. If the final release requires a signature and the approved key is unavailable in the authorized environment, that specific signing step needs the owner-held credential; this does not block current repository development.

Do not claim E5/E6/E7 from current focused tests. The release stays NOT SHIPPABLE until its current-source gates pass. The soak remains the last qualification stage, even if the currently armed `a03cc3f` window closes earlier; its verdict is evidence for that deployed candidate only.

## References

- [`AGENTS.md`](../AGENTS.md) — transaction and verification requirements.
- [`SCOPE.md`](SCOPE.md) — locked product authority.
- [`SYSTEM_MAP.json`](../SYSTEM_MAP.json), [`FLOW_MAP.json`](../FLOW_MAP.json), [`AUTHORITY_MAP.json`](../AUTHORITY_MAP.json), [`CONTRACT_MAP.json`](../CONTRACT_MAP.json) — current machine truth.
- [`release-status.json`](../release/release-status.json) — release gates and source identity.
- [`START-HERE.md`](START-HERE.md) — onboarding and current verification snapshot.
