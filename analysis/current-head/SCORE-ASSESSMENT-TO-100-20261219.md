# Score Assessment & Plan to 100/100 — 2026-12-19

**Build source:** `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` (branch `dev/fresh-eyes-100`)
**Board:** **2/6 PASS, 4/6 OPEN — NOT SHIPPABLE** (`truth_artifacts`, `evidence_debt` PASS; `component_audit`, `release_signature`, `clean_host_e5`, `soak_24h` OPEN/FAILED)
**Working method:** ChatGPT Free (web) + GitHub-centered iterative rounds; each round is a bounded vertical slice with its own prompt, evidence, records commit and structured report. GitHub docs are the persistent memory; chat is not treated as memory.

## 1. Authoritative release-gate score (not an opinion)

| Metric | Value |
|---|---|
| Release gates PASS | **2 / 6** |
| Gate completion | **33.3%** |
| Shippable | **NO** (`production_qualified=false`) |
| `truth_artifacts` | PASS (`TRUTH_VALID`, `SUMMARY_VALID`) |
| `evidence_debt` | PASS |
| `component_audit` | OPEN — Part II Windows-Verified 4/5: no recorded current-source host preflight/deploy; ignored `build/x64/*.sys` files are not evidence |
| `release_signature` | OPEN — signed `02f1f19c` tree was built from `9c7ff59`, predates current source `73dfa91` |
| `clean_host_e5` | OPEN — only the `02f1f19c` bundle has a recorded deploy/preflight |
| `soak_24h` | **FAILED/latched** — live window `e5-soak-20261217-postboot`; latest recorded `check-20261219-143902.json` FAIL at 47.66/24.0 h, daemon DEGRADED (services RUNNING), `minifilter_ring_dropped` 5961 > loss budget 0 |

This gate score is the authoritative release quantity. No document or plan may upgrade it without recorded evidence at the current source.

## 2. Engineering readiness scorecard (current strict reassessment)

Weights follow the existing 100-point project rubric in `docs/PHASE-PLAN-STATUS.md`. Scores below are re-assessed strictly against evidence available at current source `73dfa91`; they are planning estimates, not a certification.

| Category | Weight | Current | Gap / evidence basis |
|---|---:|---:|---|
| Architecture | 15 | **13** | 10-step flow mapped; TCP reassembly gap is declared and still an architectural capability gap (-2). |
| Detection | 20 | **17** | 30 rules with E2 positive/negative pins; live L7 R9059 fire is historical at `9c7ff59`; dataset-wide host-path accuracy/FP/FN not re-measured at `73dfa91`, full rule matrix not re-qualified (-3). |
| Forensics | 15 | **13** | Chain/CRC/replay/HMAC covered by tests; F-01 forensic-chain HMAC key is not provisioned on the live host (keyed chain not active in production); retention/redaction remains a residual (-2). |
| Security | 15 | **14** | Threat model, IPC negatives, crypto audit, SBOM, 0-vuln posture, Dependabot, fail-closed checks; current-source host security-boundary re-qualification (driver install/load/unload + permission negatives) not performed (-1). |
| Testing | 15 | **13** | 305 release/docs tests pass; ring E2 host harness 5 cases; full current-source suite including Windows/WDK host tests not run and Zig branch-coverage tooling gap remains (-2). |
| Performance | 10 | **7** | Latency/resource baseline is historical at an earlier source; `RING-DYNAMIC-001` changes the ring memory path and has not been re-measured under load/24 h soak (-3). |
| Release | 10 | **0** | NOT SHIPPABLE: 4/6 gates open; soak FAILED/latched (-10). |
| **Total** | **100** | **77** | **23 points remain**, mostly requiring real host/owner evidence plus closure of declared source gaps. |

## 3. Path to 100/100 (dependency-ordered)

Do source-level changes FIRST (any source change moves the build source and resets host qualification). Then freeze once and perform WDK rebuild/deploy/preflight/signature/soak once.

### Track A — close remaining source-level gaps before freeze
1. **Architecture (+2):** implement TCP flow reassembly (or formally re-scope only by owner decision; no silent waiver) with E2/E3 tests and documented limits.
2. **Forensics (+2):** retention/redaction vertical slice with tests if required for 100; execution of F-01 keyed-chain provisioning is an operational host step (key generated/stored per runbook, no secret in repo).
3. **Testing (+2):** full current-source test matrix, Windows/WDK test coverage, and the declared branch-coverage or equivalent mutation/coverage proof.
4. **Detection/Performance prep (+3/+3):** add current-source dataset-wide accuracy/FP/FN measurement plan and re-run E2-STRESS/latency/resource benchmark after the source freeze.

### Track B — one-time Windows host qualification (elevated)
5. **WDK rebuild + test-sign** WFP and minifilter drivers plus runtime from the frozen source; record artifact hashes, no source drift afterwards.
6. **Clean-host deploy** with recorded deploy artifact bound to the frozen source.
7. **Elevated clean-host preflight + E5 residuals:** E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof; permission negatives and driver lifecycle; record every artifact.
8. **F-01 provisioning:** provision forensic-chain HMAC key per `scripts/provision-forensic-chain-key.ps1` under soak guard, restart, confirm `KEYED (HMAC-SHA256)` diag and evidence record.
9. **Owner signature:** owner signs the new bundle tree with offline Ed25519 key; verify with `tools/sign_release.py`; record only public anchor/signature metadata.

### Track C — release gates closed
10. **Fresh 24 h soak window** on the new bundle with fail-closed monitor/guard, unique latch, zero problems and zero loss; never relax loss budget/verdict/latch rules. Current live window remains FAILED/latched.
11. **Final records rebaseline:** `rebuild_truth.py`, `truth.py verify`, `check_summary.py`, `doc_checker.py`, `release_engineering.py --verify`, full `pytest tests/release tests/docs`, `final_audit.py --release-check` until **6/6 PASS + TRUTH_VALID** — only then declare SHIPPABLE and update score to 100/100.

## 4. Iterative round protocol (ChatGPT Free + GitHub)

Each round: small bounded scope -> target HEAD recorded -> vertical slice with tests (E2/E3/E5 as applicable) -> patch commit (moves source if code) -> records commit immediately (`rebuild_truth.py`, truth maps, T20/audit, release-status, continuity docs, evidence) -> push branch -> fast-forward `main` without touching live `monitor.log`/latch/services -> structured Thai report.

Continuity documents updated every round: `README.md`, `PROJECT_PLAN.md`, `ARCHITECTURE.md`, `DEVELOPMENT_LOG.md`, `TODO.md`, `CHANGELOG.md`, `TECHNICAL_SPECIFICATION.md`, `docs/START-HERE.md`, `docs/PHASE-PLAN-STATUS.md`, `analysis/current-head/` evidence records.

### Guardrails (non-negotiable)
- No relaxation of loss budget, thresholds, verdict, latch, soak rules or gate definitions.
- Never claim E5/E6/E7/PASS/signature/deploy/driver/soak success without recorded evidence at current source.
- Never write secrets/owner keys into prompts, repo or logs; only public keys/hashes.
- Live monitor/latch/service state is read-only for records work; do not clear latches or overwrite live `monitor.log`.
- Preserve pinned strings: `| Host-evaluable | 22/23 |`, `**22/23** — R2003 blocked by FN-1`, `host-evaluable coverage (R2003/FN-1)`.

## 5. Immediate next decision

- **If priority is "shippable" first:** freeze source `73dfa91` now, run Track B/C on the existing source; the remaining declared gaps (Track A) stay open and the strict score remains below 100 even after 6/6 gates.
- **If priority is genuine 100/100:** execute Track A source closure (new vertical slices, new E2/E3 evidence), then freeze once and run Track B/C exactly once on the final source. This avoids paying the expensive host qualification/signing/soak cost more than once.
