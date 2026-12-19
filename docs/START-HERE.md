# Start here — AEGIS NIDS Windows

**Current repository build source:** `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` (branch `dev/fresh-eyes-100`; ADR-0008; verify live with `python tools/truth.py verify`).
**Records tip:** read `git rev-parse HEAD`; records-only commits can move without changing the build source.
**Release:** **NOT SHIPPABLE** (head board 2/6 PASS, 4/6 OPEN). `component_audit` (Windows-Verified requires a recorded current-source preflight/deploy), `release_signature`, `clean_host_e5` are open at this source and `soak_24h` is **FAILED** (window `e5-soak-20261217-postboot` latched 2026-12-18T14:59:05+07:00; latest recorded check-20261219-143902.json FAIL 47.66/24.0 h, daemon DEGRADED, minifilter ring dropped 5961 > loss budget 0). `RING-DYNAMIC-001` is implemented at E2 (host harness only); no driver load, deploy or soak PASS is claimed at this source.
**Authority:** detection-only / observe-only; no component authorizes a production host effect.

This page is an onboarding index, not evidence. Do not promote test or host results from older source commits to current proof. The active soak/T20 records are owner-maintained; preserve their contents and follow their stated boundaries. Final soak remains the last qualification stage after code, integration, Windows qualification, packaging and signing.

## Read in this order

1. [`AGENTS.md`](../AGENTS.md) — patch transaction, evidence, stop-line and truth rules.
2. [`AI_CONTEXT.md`](../AI_CONTEXT.md), then `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, and `EVIDENCE_INDEX.json` — machine-readable current truth. Verify the source stamp before relying on them.
3. [`SCOPE.md`](SCOPE.md) and [`release-status.json`](../release/release-status.json) — current product authority and release disposition.
4. [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) — dependency-ordered phases and completion gates, plus [`PHASE-1-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-1-CLOSEOUT-20261210.md) and [`PHASE-2-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md) for current-head closeouts and [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md) for the historical executed gate record. Phase 1 gate: PASS at census level. Phase 2: repository proof PASS at E2/E3; Windows file-sink qualification remains open under Phase 6. Phases 3–5: historical source-level records only. Phase 6: partial. Phases 7–9: not complete.
5. [`COMPONENT_MATRIX.md`](runtime/COMPONENT_MATRIX.md) and [`OPERATOR-SURFACE-MATRIX.md`](OPERATOR-SURFACE-MATRIX.md) — current component roles and operator view-to-runtime edges. The component matrix explicitly supersedes older launch tables.
6. [`PRODUCTION_READINESS.md`](gates/PRODUCTION_READINESS.md), [`truth.py`](../tools/truth.py), and [`check_summary.py`](../scripts/check_summary.py) - evidence and verification rules. Current strict score and plan to 100/100: [`SCORE-ASSESSMENT-TO-100-20261219.md`](../analysis/current-head/SCORE-ASSESSMENT-TO-100-20261219.md).
7. [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md) — owner-maintained active soak record and its exact conditions. Do not replace its candidate, alter its thresholds, or change the host runtime during its window.

## Current development state

- Repository build source is `73dfa91` (RING-DYNAMIC-001 dynamic chunked minifilter ring + host E2 harness; `c9632e5` Windows-Verified recorded-preflight rule; branch `dev/fresh-eyes-100`). No WDK rebuild, driver load, host deploy/preflight, owner signature or soak PASS is claimed at this source.
- Live window `e5-soak-20261217-postboot` (deployed `02f1f19c` bundle from `9c7ff59`) is FAILED and latched: latest check-20261219-143902.json FAIL at 47.66/24.0 h, daemon `DEGRADED` (services RUNNING), `minifilter_ring_dropped` 5961 > loss budget 0; all other loss/shed counters 0.
- Phase 1 gate: PASS (census). Phase 2 repository proof is PASS at E2/E3; Windows file-sink qualification remains open under Phase 6; Phases 3–5 are historical source-level records only. Phase 6 is partial: current source has no E5; E5-18/E5-19/E5-21 remain NOT_PROVEN. Phase 7 `release_signature` is OPEN at current source. Phase 8 soak is last and currently FAILED/latched pending a fixed deploy and fresh window.
- Work follows the order and gate criteria in the project completion plan. A later Windows/host proof never moves backwards into an earlier gate: it is recorded under Phase 6 or the release board.

## Verification snapshot

At build source `73dfa91`, the following checks were run in the current round:

- `python tools/truth.py verify` → `TRUTH_VALID`.
- `python scripts/check_summary.py` → `SUMMARY_VALID` (historical or missing evidence pointers remain explicitly classified; see `EVIDENCE_INDEX.json` for the current count).
- `python -X utf8 -m pytest tests/release tests/docs -q` → 305 passed (includes ring/driver/release-board/vr/truth/truth-source tests).
- `python tools/final_audit.py --release-check` (with owner trust anchor) → NOT SHIPPABLE, 2/6 PASS, 4/6 OPEN (`truth_artifacts`, `evidence_debt` PASS; `component_audit`, `release_signature`, `clean_host_e5`, `soak_24h` OPEN).

These are truth/documentation regression checks only. They do not establish full-suite, Windows E5, E6, E7, signing, or soak completion.

## Navigation

- [Operator usage manual](AEGIS_Operator_Usage_Manual.md)
- [Operator surface matrix](OPERATOR-SURFACE-MATRIX.md)
- [Canonical architecture](architecture/ARCHITECTURE_CANONICAL.md)
- [Historical architecture snapshot](architecture/ARCHITECTURE-TRUTH.md)
- [Current plan to completion](PROJECT-COMPLETION-PLAN.md)
