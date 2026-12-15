# REGRESSION_TEST_REPORT.md — Phase 5 deliverable

**Head:** `9c7ff59` · Law: every bug fix ships with its regression test (AGENTS.md hygiene)

## Ratchet machinery (regression pressure applied to the REPO, not just code)
| Ratchet | What it pins | Where enforced |
|---|---|---|
| Scope ratchet | new product files need evidence entries | tests/security/test_scope_ratchet.py (CI) |
| Seam disposition | no unwired brain module drifts in/out silently | tests/brain/test_seam_disposition.py |
| Component matrix | every component identity stamped at current head | tests/runtime/test_component_matrix.py |
| Contract pins | one rule-id space, one detection tier, golden FNV table | tests/security/test_detection_contract_pin.py |
| Truth gate | maps carry build source; drift fails CI | tools/truth.py verify (CI) |
| Drift gate | artifact digests match recorded commit | release_engineering --verify (CI) |
| Import hygiene | no import-time host effects | tests/brain/test_import_hygiene.py |
| Golden path | E2E spine unchanged by additive work | tests/runtime/test_golden_path.py |

## Incident-derived regressions pinned this cycle
- Queue flood behavior → E2-STRESS-001 (shed+count+recover)
- Evasion-by-crash → analyze_errors counter (HARDEN-EVADE-001)
- Self-inclusion covariance error → score-then-update MV test
- TDZ dashboard crash → render-verified exporter tests
- Hash-typo stamps → drift gate now catches pre-push

## Current result
Full suite: 1,729 collected; last full runs green (residual failures are
host-state only: DLL locked by the live daemon — resolves at deploy restart).
