# Start here — AEGIS NIDS Windows

**ACTIVE SOAK ARTIFACT SOURCE:** `a03cc3f8f059537f259283471452b2fa59eecd34` (deployed candidate; do not replace during its window)  
**CURRENT REPO BUILD SOURCE:** `f42a5365c83bf2540fb0e1f661a67619585e5a45` (verify with `python tools/truth.py verify`; records-only commits do not move it)  
**RECORDS TIP:** read `git rev-parse HEAD` for the live value (this page is a records commit and cannot contain its own SHA)  
**BOARD:** **2/6 open — `release_signature`, `soak_24h` — NOT SHIPPABLE.** No E7 claim. The 24 h window armed `2026-12-08T16:41:48` at gate budgets `0/0` is **IN_PROGRESS**; see `analysis/current-head/SOAK-WINDOW-20261208.md`.  
**AUTHORITY:** detection-only. Rust PEP is a detection/evidence authority; no component authorizes a host effect.

This page is an onboarding index, not a new proof. It points to the current truth surfaces and to the exact order in which work may resume. It changes no evidence level, gate verdict or authority.

## 1. Read in this order

1. `AGENTS.md` — control loop, STOP-THE-LINE triggers, patch transaction fields, test matrix.
2. `AI_CONTEXT.md` plus `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json` — machine-readable truth. Verify their build-source stamp before relying on them.
3. `analysis/current-head/SOAK-WINDOW-20261208.md` — the armed window, what voids it, what was run inside it, and what is deferred. The `AA3B7B0` closeout/gaps pages are HISTORICAL at this source.
4. `docs/gates/PRODUCTION_READINESS.md` and `tools/final_audit.py` — the gate board and the rules that evaluate it. Regenerate the board with the tool; do not trust a prose board line.
5. `analysis/current-head/REMAINING-GAPS-DISPOSITION-AA3B7B0-20261126.md` — the last disposition pass (HISTORICAL at this source; still the reference for `CLOSED as documented gap`).
6. `docs/DOCS_LIFECYCLE.md` and `analysis/historical/HISTORICAL-NAMESPACE.md` — what is frozen, archived or historical.
7. `docs/PROJECT-COMPLETION-PLAN.md` — current delegated repository work and ordered phase gates. `docs/PATH-TO-COMPLETE.md` is a historical `a03cc3f` closeout snapshot, not current project status.
8. `analysis/current-head/SOAK-225843-FINALIZER-FAIL-AA3B7B0-20261127.md` and `SOAK-VOID-LATE-FINALIZER-GAPS-FIRST-AA3B7B0-20261127.md` — the real finalizer verdicts (`FAIL`) and the STOP-THE-LINE runtime swap. Neither closes a gate.
9. `docs/OWNER-ACTIONS.md` — the short card separating what still needs owner input from what the agent can do immediately.

## 2. Where development actually starts

| Issue | Disposition at this records tip |
|---|---|
| `soak_24h` | **The live item.** Window armed `2026-12-08T16:41:48` at `0/0` on the `a03cc3f` bundle; the SYSTEM task `AegisSoakMonitor_20261208` checks it every 20 min and writes the verdict itself. Close procedure and void conditions: `analysis/current-head/SOAK-WINDOW-20261208.md`. Nothing restarts the service or driver until it closes. |
| `release_signature` | **Open, owner key.** `release/T20-final/128c7f5` signs `c01e809`; the shipped runtime is `a03cc3f`, so the signed tree predates it. The owner key stays external; only the public anchor `DCNPphsq…` is recorded. |
| #54, #55 | HISTORICAL at this source: those windows (`225843`, `c01e809`) ended `FAIL`/VOID and carry no credit. Their lesson is encoded in the current window: one monitor, one owner, no second finalizer, no mid-window swap. |
| #47 P0 items 1–3, #50, #51, #53 | Kernel/WFP source work remains frozen pending an explicit owner disposition; the detection-only posture is unchanged. Records reconciliation work (#48, #49, #52) is complete. |
| CI | Both workflows are the live check: `AEGIS CI` (canonical matrix) and `Host Regression (Phase T+K)`. A red run is a defect to fix, not a fact to explain away; the 2026-12-08 `test_aegisctl` timeout and the WDK coverage drift were both fixed that way. |

## 3. Truth commands (records-only, no host effect)

Measured at build source `a03cc3f` on 2026-12-08, read from this host and its
committed tools — not copied forward from an older source:

- `python tools/truth.py verify` → `TRUTH_VALID` (maps carry `a03cc3f`, ancestor
  of HEAD, source history and worktree clean).
- `python scripts/check_summary.py` → `SUMMARY_VALID`.
- `python scripts/doc_checker.py` → `0 FAIL, 0 WARN, 23 total`.
- `python tools/release_engineering.py --verify` → `OK - 708 artifacts ...
  source_commit=a03cc3f`.
- `python tools/ci_coverage.py` → exit 0, every required project has a CI job
  (`drivers` is a documented manual-workflow gap, `e2e` stays a decision).
- pytest, run in read-only chunks while the soak window was open: `tests/tools
  tests/contracts tests/forensics tests/docs tests/policy_signing` 562 passed;
  `tests/release tests/security` 698 passed; `tests/runtime` minus
  `test_harness_integration.py` 322 passed + 23 subtests; `tests/cython
  tests/brain brain` 92 + 88 passed with zero skips; the remaining
  `tests/wfp tests/integration tests/e2e tests/host_telemetry tests/ips
  tests/federation tests/lab tests/pep tests/typescript tests/adapters
  tests/vectors tests/reliability` 190 passed with 2 deferred errors that need
  an elevated sensor bind. `zig build test --summary all` at `a03cc3f` → 20/20
  steps, 3419/3419 tests, exit 0, zero skips. All of this is E2 unless a line
  says otherwise; no single full-suite invocation has been run because the
  deferred files start/stop the service.
- `python tools/sign_release.py --verify --dir release/T20-final/128c7f5` →
  `PASS`, but that tree contains `c01e809`, not `a03cc3f`: `release_signature`
  is **OPEN** for the shipped runtime.
- `python tools/final_audit.py --check` with the owner anchor → `NOT SHIPPABLE
  (2/6 gates open: release_signature, soak_24h)`; T20 drift is reverted after
  every check.
- CI: `AEGIS CI` and `Host Regression` are green at `50e372e`; later pushes are
  read live with `gh run list` and are not credited until they report success.

## 4. Hard rules until a valid current-source soak PASS exists

- Do not touch the host, binaries, service, drivers, soak window or finalizer.
- Keep the scoped #47/#50/#51/#53 stop-line items frozen until their required disposition. The user has separately authorized repository development under `docs/PROJECT-COMPLETION-PLAN.md`; follow its ordered phase gates and patch transactions.
- Do not relax, skip, xfail or edit a guard, gate, verdict or test to hide a failure.
- Accept a soak only with a real `soak-24h-final.json` whose `verdict=PASS`, `elapsed_hours>=24`, empty problem list, counter deltas consistent with the raw checks, and a binary set whose hashes still match the arm-time hashes. The gate budgets are `0/0`; the daemon's own internal 3500 is not the gate. A VOID/FAIL is recorded honestly.
- `docs/gates/T20_100pct_audit.{json,md}` stay at their historical `8f01825` stamp. The real artifact is in place but is `FAIL`; `final_audit.py --check` rewrites those files on every run, so that drift is reverted before each commit.
- A soak PASS alone does not create E7, a new release identity or production qualification.

## 5. Do not infer

- Narrow E5/E6 proofs at older sources are not the full 23-rule host matrix, a full Windows E5 or kernel IDS qualification. The current `clean_host_e5` gate PASS is the 2026-12-06 preflight bound to that installer/runtime/driver hash set; it is not a soak.
- The Ed25519 record signature is not Authenticode and is not a driver-load claim.
- Published `v1.1` / `466a226` / `a53eda8` evidence is HISTORICAL relative to this build source, and so are the `c01e809`, `aa3b7b0` and `87a038b` records.
- A documented gap with `CLOSED as documented gap` is still `NOT_RUN` / `NOT_PROVEN` underneath.
