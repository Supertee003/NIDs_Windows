# TODO — AEGIS NIDS Windows

**As of:** 2026-12-19 · **Source:** `4bbac96` · **Release:** NOT SHIPPABLE (2/6 PASS, 4/6 OPEN; soak FAILED/latched)

## P0 — Blocking release (must fix and re-qualify)

- [ ] **Fix minifilter resume-storm data loss** (root cause of failed soak): redesign ring/capture handling for host sleep/hibernate resume without relaxing loss budget/verdict; add unit/integration regression tests in `drivers/minifilter/aegis_minifilter_comm.c` / `src/capture/minifilter_reader.zig` (or chosen design); record evidence. Do not just enlarge the 16 MiB ring without proof.
- [ ] **Rebuild affected runtime/drivers** from fixed source (source commit will move; rebuild truth maps).
- [ ] **Deploy fixed bundle on clean host** and record deploy artifact.
- [ ] **Owner action:** sign new release bundle tree with owner Ed25519 key (offline custody; only public anchor recorded) and verify with `tools/sign_release.py`.
- [ ] **Re-run elevated clean-host preflight** (`clean_host_e5`) bound to the new deployed bundle and current source.
- [ ] **Arm and complete fresh 24 h soak window** on fixed deployed bundle with corrected fail-closed monitor/guard; host must stay stable (no rebuild/deploy/reboot); close ≥24 h with zero problems and no latch.
- [ ] **Final audit:** `python tools/final_audit.py --release-check` (with owner trust anchor env) must show 6/6 PASS + `TRUTH_VALID`; only then flip release status to shippable.

## P1 — Known findings / evidence debt

- [ ] **F-01 (MEDIUM):** provision forensic chain HMAC key on installed host using `scripts/provision-forensic-chain-key.ps1` (soak-guarded; elevated/owner host step; NOT yet executed). Verify keyed chain records after post-soak provisioning.
- [ ] **E5-18:** rollback re-execution proof on clean host (elevated).
- [ ] **E5-19:** uninstall/cleanup proof on clean host (elevated).
- [ ] **E5-21:** browser proof for dashboard operator surface (elevated/owned browser).
- [ ] Confirm PR #96 / dev branch changes are merged to `main` and CI green on the new head; keep PR/issue state accurate.

## P2 — Roadmap / curriculum gaps (from deep audit, S12–S19)

- [ ] Review documented S12–S19 source/curriculum gaps in `analysis/current-head/` deep audit records and implement next vertical slices with E2/E3 evidence.
- [ ] Keep test suites green: full pytest (non-host), `zig build test`, Go tests, `cargo test`, CMake build, `doc_checker`, `truth.py verify`, `check_summary.py`.
- [ ] Update machine maps/evidence index after every source slice (`python tools/rebuild_truth.py`, evidence index updates).
- [ ] Maintain continuity docs (`PROJECT_PLAN.md`, `DEVELOPMENT_LOG.md`, `TODO.md`, `TECHNICAL_SPECIFICATION.md`) after every round.

## Guardrails (do not do)

- Do not relax/skip/xfail any gate, loss budget, threshold, verdict, soak rule, or guard; do not claim PASS/E5/E6/E7/signature/driver/HLK/catalog/Authenticode without evidence.
- Do not modify runtime logs/services or host deployed runtime during a live soak window unless intentionally restarting qualification with a new window.
- Do not put secrets/private keys in repository or prompts.
