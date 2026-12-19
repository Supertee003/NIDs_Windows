# Start here — AEGIS NIDS Windows

**Current repository build source:** `4bbac968290790b723f19e6a51a4b1960476ea3f` (ADR-0008; verify live with `python tools/truth.py verify`).
**Records tip:** read `git rev-parse HEAD`; records-only commits can move without changing the build source.
**Release:** **NOT SHIPPABLE** (head board 2/6 PASS, 4/6 OPEN). `component_audit`, `release_signature`, `clean_host_e5` are open at this source and `soak_24h` is **FAILED** (window `e5-soak-20261217-postboot` latched 2026-12-18T14:59:05+07:00; latest check FAIL 47.0/24.0 h, daemon DEGRADED, minifilter ring dropped 5961).
**Authority:** detection-only / observe-only; no component authorizes a production host effect.

This page is an onboarding index, not evidence. Do not promote test or host results from older source commits to current proof. The active soak/T20 records are owner-maintained; preserve their contents and follow their stated boundaries. Final soak remains the last qualification stage after code, integration, Windows qualification, packaging and signing.

## Read in this order

1. [`AGENTS.md`](../AGENTS.md) — patch transaction, evidence, stop-line and truth rules.
2. [`AI_CONTEXT.md`](../AI_CONTEXT.md), then `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, and `EVIDENCE_INDEX.json` — machine-readable current truth. Verify the source stamp before relying on them.
3. [`SCOPE.md`](SCOPE.md) and [`release-status.json`](../release/release-status.json) — current product authority and release disposition.
4. [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) — dependency-ordered phases and completion gates, plus [`PHASE-1-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-1-CLOSEOUT-20261210.md) and [`PHASE-2-CLOSEOUT-20261210.md`](../analysis/current-head/PHASE-2-CLOSEOUT-20261210.md) for current-head closeouts and [`gates/PHASE-GATES-20261209.md`](gates/PHASE-GATES-20261209.md) for the historical executed gate record. Phase 1 gate: PASS at census level. Phase 2: repository proof PASS at E2/E3; Windows file-sink qualification remains open under Phase 6. Phases 3–5: historical source-level records only. Phase 6: partial. Phases 7–9: not complete.
5. [`COMPONENT_MATRIX.md`](runtime/COMPONENT_MATRIX.md) and [`OPERATOR-SURFACE-MATRIX.md`](OPERATOR-SURFACE-MATRIX.md) — current component roles and operator view-to-runtime edges. The component matrix explicitly supersedes older launch tables.
6. [`PRODUCTION_READINESS.md`](gates/PRODUCTION_READINESS.md), [`truth.py`](../tools/truth.py), and [`check_summary.py`](../scripts/check_summary.py) — evidence and verification rules.
7. [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md) — owner-maintained active soak record and its exact conditions. Do not replace its candidate, alter its thresholds, or change the host runtime during its window.

## Current development state

- Repository build source is `cce04ce` (PATCH-NETWORK-PARITY-SOAK-NEXT-001; the armed soak window still qualifies the deployed bc213cc bundle only). WFP stale-block cleanup, minifilter client-port handling, Brain severity mapping, CONTRACT-11 v2 (versioned Brain wire with refusal rules), the redacted payload-manifest boundary, and the optional policy artifact parity boundary have source/contract evidence. Both kernel drivers and every user-mode component compile on this Windows host; driver load/unload, Windows ETW lifecycle, cross-process pipe integration, and file-sink rotation remain NOT_PROVEN.
- `MOUTH-TRUTH-001` aligns Mouth, `aegisctl`, maps and the operator surface matrix. `COMPONENT-MATRIX-TRUTH-001` replaces the outdated runtime matrix and removes legacy host-enforcement claims from that current-facing document.
- Phase 1 gate: PASS (census). Phase 2 repository proof is PASS at E2/E3; Windows file-sink qualification remains open under Phase 6; Phases 3–5 are historical source-level records only. Phase 6 is partial: compile-level PASS, load/install and E5 rows open. Phase 7 is BLOCKED on owner-held signing material. Phase 8 soak is last.
- Work follows the order and gate criteria in the project completion plan. A later Windows/host proof never moves backwards into an earlier gate: it is recorded under Phase 6 or the release board.

## Verification snapshot

At the current-head Phase 1/2 closeouts, the following checks passed against build source `cce04ce`:

- `python tools/truth.py verify` → `TRUTH_VALID`.
- `python scripts/check_summary.py` → `SUMMARY_VALID` (462 evidence entries; historical or missing evidence pointers remain explicitly classified).
- `python -m pytest tests/security/test_map006_runtime_truth.py -q` → 16 passed.

These are truth/documentation regression checks only. They do not establish full-suite, Windows E5, E6, E7, signing, or soak completion.

## Navigation

- [Operator usage manual](AEGIS_Operator_Usage_Manual.md)
- [Operator surface matrix](OPERATOR-SURFACE-MATRIX.md)
- [Canonical architecture](architecture/ARCHITECTURE_CANONICAL.md)
- [Historical architecture snapshot](architecture/ARCHITECTURE-TRUTH.md)
- [Current plan to completion](PROJECT-COMPLETION-PLAN.md)
