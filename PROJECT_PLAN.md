# PROJECT_PLAN — AEGIS NIDS Windows

**As of:** 2026-12-19
**Current build source:** `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` (branch `dev/fresh-eyes-100`; verify live with `git rev-parse HEAD` and `python tools/truth.py verify`)
**Current release state:** **NOT SHIPPABLE** — `python tools/final_audit.py --release-check` at this source: **2/6 PASS, 4/6 OPEN**
- PASS: `truth_artifacts`, `evidence_debt`
- OPEN: `component_audit` (Part II Windows-Verified 4/5: no recorded current-source preflight/deploy; ignored `build/x64/*.sys` files are not evidence), `release_signature` (owner-signed `02f1f19c` tree from `9c7ff59` predates this source), `clean_host_e5` (no deploy/preflight from this source), `soak_24h` **FAILED** (live window `e5-soak-20261217-postboot` latched at `2026-12-18T14:59:05+07:00`; latest recorded `check-20261219-141902.json` FAIL 47.33/24.0 h, daemon DEGRADED, `minifilter_ring_dropped` 5961 > loss budget 0). `RING-DYNAMIC-001` is implemented at E2 (host harness only); no driver load, deploy or soak PASS is claimed.

> This is the working plan. The technical contract lives in [`TECHNICAL_SPECIFICATION.md`](TECHNICAL_SPECIFICATION.md), the work log in [`DEVELOPMENT_LOG.md`](DEVELOPMENT_LOG.md), and active tasks in [`TODO.md`](TODO.md). Authoritative gate state is always [`release/release-status.json`](release/release-status.json) plus live `tools/final_audit.py`.

## 1. Objective

Make AEGIS NIDS Windows genuinely shippable on real Windows hosts: every claim backed by evidence at its correct level (E0–E7), detection-only / observe-only boundary enforced in code, no fake PASS, no silent loss, and an honest fail-closed release gate. Work proceeds in iterative rounds with context continuity kept in the repository/GitHub.

## 2. Non-negotiable rules

1. **Detection-only / observe-only**: no production host effect. `host_effect_capable=false`; PEP/Rust evaluates and produces evidence only.
2. **Fail-closed gates and verdicts**: never relax/waive/skip/xfail a gate, budget, threshold, verdict, or soak acceptance rule. Fail-closed semantics stay intact.
3. **Truth hierarchy**: runtime behavior > current source > build config > current-head machine manifests > AGENTS/ADR > current-head evidence > reports at HEAD > README > assumptions.
4. **ADR-0008 source boundary**: after any source/build change run `python tools/rebuild_truth.py`; records-only commits do not move the build source.
5. **Evidence honesty**: do not claim E5/E6/E7, signature, driver, HLK, catalog, Authenticode or soak PASS without the actual artifact at the current source. Historical results stay labeled historical.
6. **Soak validity**: a soak verdict applies only to the deployed build source/bundle; a rebuild/deploy/runtime swap opens a new window.
7. **No secrets in files/prompts**: owner keys stay external; only public keys are recorded.
8. **Preserve required evidence strings** exactly where they appear:
   - `| Host-evaluable | 22/23 |`
   - `**22/23** — R2003 blocked by FN-1`
   - `host-evaluable coverage (R2003/FN-1)`
   - Owner public keys: `DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=`, `txigrGWzVRf/zJ3OGdrctW2eBqqy18LOJv6dY5keJ6o=`, trust anchor `+f6RrjIgauqfpnYBbBGseE0GdgjLPtvg/2ZT87QB8Qw=`

## 3. Phase ledger (project phases)

Canonical phase numbering lives in [`docs/PROJECT-COMPLETION-PLAN.md`](docs/PROJECT-COMPLETION-PLAN.md). Snapshot at this source:

| Phase | Scope | State |
|---|---|---|
| 0 | Baseline audit / protective guardrails | DONE | 
| 1 | Component census & maps | PASS (census level) |
| 2 | Forensic / repository proof | PASS at E2/E3 |
| 3–5 | Integration / reliability / operator surfaces | Historical source-level records; current-source host proof open |
| 6 | Windows E5 qualification | Partial at deployed source: E5-01..E5-17 PASS historically; E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof NOT_PROVEN; current source has no E5 |
| 7 | Release engineering / signing | `release_signature` OPEN at current source (signed tree predates it) |
| 8 | 24 h soak | **FAILED** — live window latched; fresh deploy + fresh window required |
| 9 | Post-release operational readiness | Out of release gate |

## 4. Current work rounds (approved audit remediation)

### Round 1 — Context baseline & review fixes (complete)

- [x] Establish live truth snapshot across worktrees (source `73dfa91`, board 2/6, soak FAILED/latched).
- [x] Make `Windows-Verified` independent of local ignored `build/x64/*.sys` files: requires a recorded PASS clean-host preflight bound to a deploy artifact from the current runtime source; regression tests added (`c9632e5`).
- [x] Verify and fix external review findings with tests:
  - W1-01 rules mutation partial-success / HTTP 409 (`tools/aegisctl/web_dashboard/app.py`, tests)
  - W3-02..04 Mouth JSON parser strictness + precedence (`mouth/windows_sec_monitor.rs`, Rust unit tests)
  - W3-05..07 aegisctl snapshot exit codes / CHECK_ERROR / components_error (`tools/aegisctl.py`, tests)
  - W3-01 reviewed and rejected as unreachable on production path (documented in `analysis/current-head/EXTERNAL-REVIEW-ROUNDS-20261218.md`).
- [x] Make soak gate read periodic `check-*.json` and sticky `failure-latch.json` fail-closed (`tools/final_audit.py`, tests).
- [x] Record live soak failure evidence + disposition in repo.
- [x] Align `release/release-status.json` and top-level truth docs to NOT SHIPPABLE (2/6 PASS, 4/6 OPEN).
- [x] Maintain GitHub continuity docs (`PROJECT_PLAN.md`, `TECHNICAL_SPECIFICATION.md`, `DEVELOPMENT_LOG.md`, `TODO.md`, `ARCHITECTURE.md`, `CHANGELOG.md`).

### Round 2 — Fix minifilter resume-storm data loss (E2 implementation complete; host qualification open)

Root-cause problem: the 16 MiB minifilter ring (`AEGIS_RING_SIZE` in `drivers/minifilter/aegis_minifilter_comm.c`, enlarged in `0954086`) overflowed during a host hibernate/fast-resume burst on 2026-12-19 (ring dropped 5961 then stabilized; daemon degraded). A real fix must survive suspend/resume without weakening the zero-loss budget or soak verdict.

- [x] Implement `RING-DYNAMIC-001` (`drivers/minifilter/aegis_minifilter.h`, `aegis_minifilter_comm.c`): chain of 1024-record chunks grown on demand under the existing file-scope spinlock; 16 MiB retained steady-state pool budget, 64 MiB hard ceiling (139 chunks / 142,336 records, ~3.4x the measured burst); spare chunks returned to the pool as backlog drains; true cap/pool exhaustion still increments `DroppedEvents`; record layout and `READ_EVENTS`/`GET_STATS` unchanged. Host E2 harness compiles the real storage functions and passes 5 cases (basic FIFO/stats, 45,000-record storm with zero drops, interleaved recycle FIFO, 143,000-write hard cap with counted drops, allocation-failure counted drop). Recorded in `analysis/current-head/PATCH-RING-DYNAMIC-001-20261219.md`.
- [ ] Rebuild/test-sign WFP + minifilter drivers and runtime from the fixed source on the Windows host.
- [ ] Deploy on clean host, record deploy artifact, obtain owner signature over the new bundle tree, rerun elevated `clean_host_e5` preflight, and run a fresh 24 h soak window with the fail-closed guard/monitor.
- Remaining risk: the ring still has no suspend/power callback and remains capacity-capped; a storm larger than 64 MiB will still fail honestly with counted drops and a failed soak, not silent loss.

### Round 3 — Re-qualify release on fixed source

1. Fresh build of runtime + drivers from fixed source.
2. Deploy on clean host; record deploy artifact.
3. Owner signs new bundle tree (owner key custody external; only public key recorded); verify signature.
4. Re-run elevated clean-host preflight (`clean_host_e5`) recording the new bundle.
5. Arm a fresh 24 h soak window on the deployed bundle with corrected fail-closed monitor/guard; keep host stable (no rebuild/deploy/reboot during window).
6. Re-run `python tools/final_audit.py --release-check` → require 6/6 PASS and `TRUTH_VALID` before declaring shippable.

### Round 4 — Remaining findings and roadmap

- F-01 (MEDIUM): provision forensic chain HMAC key using `scripts/provision-forensic-chain-key.ps1` (soak-guarded, elevated/owner step; NOT yet executed).
- Phase 6 residuals: E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof.
- Documented S12–S19 source/curriculum gaps from the deep audit (see `analysis/current-head/` records); implement vertical slices with real evidence.
- Keep `truth.py verify`, doc checks, pytest, Zig/Go/Rust/CMake builds green; update maps/evidence after each slice.

## 5. Definition of done for release

- All six gates PASS at the current build source, verified live with `final_audit --release-check` using the owner trust anchor.
- Soak gate PASS on a fresh, valid window bound to the deployed bundle; zero problems; no stale historical evidence used.
- Docs/maps/evidence index consistent; `TRUTH_VALID`; CI green.
- Outstanding residuals (E5-18/19/21, F-01) either closed with evidence or explicitly disclosed per scope.
- No production enforcement/IPS claim.
