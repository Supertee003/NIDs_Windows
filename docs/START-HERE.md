# Start here — AEGIS NIDS Windows

**Current repository build source:** `61cb0a84a150203cd00d4ed8558a48f609b76b7e` (ADR-0008; verify live with `python tools/truth.py verify`).
**Records tip:** read `git rev-parse HEAD`; records-only commits can move without changing the build source.
**Release:** **NOT SHIPPABLE**. `release_signature`, current-source Windows E5 qualification, and `soak_24h` remain open.
**Authority:** detection-only / observe-only; no component authorizes a production host effect.

This page is an onboarding index, not evidence. Do not promote test or host results from older source commits to current proof. The active soak/T20 records are owner-maintained; preserve their contents and follow their stated boundaries. Final soak remains the last qualification stage after code, integration, Windows qualification, packaging and signing.

## Read in this order

1. [`AGENTS.md`](../AGENTS.md) — patch transaction, evidence, stop-line and truth rules.
2. [`AI_CONTEXT.md`](../AI_CONTEXT.md), then `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, and `EVIDENCE_INDEX.json` — machine-readable current truth. Verify the source stamp before relying on them.
3. [`SCOPE.md`](SCOPE.md) and [`release-status.json`](../release/release-status.json) — current product authority and release disposition.
4. [`PROJECT-COMPLETION-PLAN.md`](PROJECT-COMPLETION-PLAN.md) — dependency-ordered phases and completion gates. Phase 1 component census is still OPEN; do not claim later phase gates are complete.
5. [`COMPONENT_MATRIX.md`](runtime/COMPONENT_MATRIX.md) and [`OPERATOR-SURFACE-MATRIX.md`](OPERATOR-SURFACE-MATRIX.md) — current component roles and operator view-to-runtime edges. The component matrix explicitly supersedes older launch tables.
6. [`PRODUCTION_READINESS.md`](gates/PRODUCTION_READINESS.md), [`truth.py`](../tools/truth.py), and [`check_summary.py`](../scripts/check_summary.py) — evidence and verification rules.
7. [`SOAK-WINDOW-20261208.md`](../analysis/current-head/SOAK-WINDOW-20261208.md) — owner-maintained active soak record and its exact conditions. Do not replace its candidate, alter its thresholds, or change the host runtime during its window.

## Current development state

- Repository build source is `6bdade2`; `WFP-STALE-BLOCK-001` removes persisted provider-owned block filters during startup, and `MINIFILTER-PORT-001` closes client ports with Filter Manager's client API. These are E2 source proofs only; WDK build and Windows driver lifecycle remain NOT_PROVEN. `BRAIN-SEVERITY-001` now pins numeric-to-label severity at E2; the Brain wire itself remains unversioned and Windows pipe integration is NOT_PROVEN.
- `MOUTH-TRUTH-001` aligns Mouth, `aegisctl`, maps and the operator surface matrix. `COMPONENT-MATRIX-TRUTH-001` replaces the outdated runtime matrix and removes legacy host-enforcement claims from that current-facing document.
- Phase 1 remains OPEN: full lifecycle/dependency/failure edges, Windows pipe/UI qualification, driver reachability and cross-surface workflow evidence are not complete.
- Work follows the order and gate criteria in the project completion plan. Do not start Phase 2–9 slices before their predecessor gates pass. Soak is last.

## Verification snapshot

At records commit `616bdcb`, the following read-only checks passed against build source `81b7a3e`:

- `python tools/truth.py verify` → `TRUTH_VALID`.
- `python scripts/check_summary.py` → `SUMMARY_VALID` (434 evidence entries; historical or missing evidence pointers remain explicitly classified).
- `python -m pytest tests/security/test_map006_runtime_truth.py -q` → 16 passed.

These are truth/documentation regression checks only. They do not establish full-suite, Windows E5, E6, E7, signing, or soak completion.

## Navigation

- [Operator usage manual](AEGIS_Operator_Usage_Manual.md)
- [Operator surface matrix](OPERATOR-SURFACE-MATRIX.md)
- [Canonical architecture](architecture/ARCHITECTURE_CANONICAL.md)
- [Historical architecture snapshot](architecture/ARCHITECTURE-TRUTH.md)
- [Current plan to completion](PROJECT-COMPLETION-PLAN.md)
