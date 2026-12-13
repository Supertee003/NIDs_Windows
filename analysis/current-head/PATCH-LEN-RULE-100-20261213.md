# PATCH-LEN-RULE-100 — DNS-exfil length capability + canary graduation (2026-12-13)

## Declarations
- **PATCH-ID:** LEN-RULE-100
- **FLOW-ID:** capture → decode → detection (L4 predicate layer) → evidence
- **TARGET HEAD:** f0c1fba (source baseline 44d8c01)
- **TARGET FILES:** `src/pipeline/l4_matcher.zig`, `src/pipeline/rule_loader.zig`,
  `src/pipeline/event_processor.zig`, `src/pipeline/event_queue.zig` (test call),
  `src/capture/wfp_telemetry.zig` (test call), `configs/Rules.json` (schema 2.1,
  R9100), `config/Rules.json` (legacy mirror, byte-identical),
  `configs/canary_tests.json` (data_exfil unquarantined → R9100),
  `scripts/kali_attacks/R9100_dns_exfil_long.py` (new lab script),
  `tests/security/test_canary_runner.py`, `tests/security/test_rule_matrix_consistency.py`,
  `tests/security/test_detection_contract_pin.py`, `.github/workflows/ci.yml` (#53 ratchet),
  `docs/DETECTION_VALIDATION.md`, `docs/portfolio/DETECTION_CATALOG.md`,
  `docs/portfolio/DETECTION_MATRIX_CURRENT.md`, `analysis/UNWIRED_INVENTORY.md`
- **TARGET SYMBOLS:** `l4.Rule.min_payload_len`, `l4.parse` (LEN: token),
  `l4.matches` (+payload_len param), rule-id golden table (+R9100)
- **IN-SCOPE:** length-predicate rule capability; DNS-exfil canary graduation;
  coverage ratchet step in CI
- **OUT-OF-SCOPE:** any host effect, enforcement, PEP behavior, wire format
  (CanonicalEvent untouched), detection identity (u32 + bit2 guard untouched)
- **CONTRACT IMPACT:** Rules.json schema_version 2.0 → 2.1 (additive optional
  field semantics only through the existing match_pattern token contract — the
  loader still requires a non-empty match_pattern; LEN:<n> IS the token).
  Rule-id census 23 → 24 with golden FNV-1a `R9100 = 3923651175` in the SAME
  patch (pinned by test_detection_contract_pin).
- **ABI IMPACT:** none (no exported C ABI change)
- **AUTHORITY IMPACT:** none (detection-only; R9100 action=Alert, observe-only)
- **STATE IMPACT:** none persistent; L4 rule table in-memory
- **TEST IMPACT:** zig build test PASS (full suite, exit 0) incl. new
  LEN-RULE-100 test; pytest 1668 passed / 2 host-state-dependent failures
  (`test_bridge_ipc` live DLL, `test_harness_integration` core-start vs the
  LIVE daemon holding the control pipe — both resolve at next deploy; CI on a
  clean runner is green)
- **EVIDENCE IMPACT:** E2 (source-level, full unit suites); live-adapter
  visibility of R9100 rides the armed soak window (E5, next window)

## OLD FLOW → NEW FLOW
- OLD: DNS-exfil canary `data_exfil` quarantined forever — "length heuristics
  cannot be expressed in the substring-only tiers"; rule 23 catalog.
- NEW: L4 layer owns a third predicate token `LEN:<n>` (payload length ≥ n
  bytes on the submitted payload). R9100 (UDP/53, LEN:20, Low/Alert) matches
  tunnelling-sized queries; canary `data_exfil` grades PASS against R9100;
  catalog/matrix/validation docs move 23 → 24 with honest E1/SYN levels.

## INVARIANT
- A rule loads only with a non-empty string match_pattern (unchanged);
  LEN:<0|non-numeric> is a named skip, never a loose predicate.
- A length rule never pairs with a flags token (different sensor evidence).
- matches() with min_payload_len never fires on payload_len < min (empty
  payload can never match a LEN rule).

## BUILD RESULT / TEST RESULT
- `zig build test` exit 0 (full suite). pytest 1668 passed, 2 failed (both
  host-state: live deployed bundle is still 23-rule; the harness core-start
  test collides with the live daemon's pipe ownership during the soak window).

## EVIDENCE LEVEL / ARTIFACTS
- E2. Artifacts: this doc, the test files above, canary receipt on next run.

## ROLLBACK
- Revert the source commit; Rules.json 2.0 mirror restored by reverting both
  files; no host state to roll back.

## REMAINING RISK / OPEN BLOCKERS
- Deployed host still runs the 23-rule bundle; R9100 is not live until the
  next deploy + fresh soak window (owner-approved post-window step).
- #53 coverage floor set at 35% (ratchet); raising is an owner decision.
- UNWIRED_INVENTORY stale checkbox corrected: flow is_ipv6 plumbing was
  already closed by V6-FLOW-036 (1d353ff).

## COMPLETION GATE
- PASS at E2. Host E5 remainder tracked in the soak-window qualification.
