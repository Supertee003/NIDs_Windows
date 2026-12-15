# TEST_STRATEGY.md — Phase 5 deliverable (Lead 5, plan §5)

**Head:** `9c7ff59` · Evidence levels E0–E7 defined in AGENTS.md (no lower-level test may claim a higher level)

## Strategy per testing type

| Type | Where it lives | Gate |
|---|---|---|
| Unit | tests/** (1,729 tests collected) + `zig build test` + `cargo test` (12 egui) + go tests | CI: AEGIS CI workflow |
| Integration | tests/adapters, tests/contracts, tests/forensics, bridge round-trip | CI: Cross-language Matrix |
| End-to-End | tests/runtime/test_golden_path.py + E5 deploy/soak windows | CI + admin-evidence windows |
| Regression | every bug fix ships with its test (honesty ratchets pin past incidents); scope ratchet prevents evidence debt | CI gates |
| Fuzz | src/fuzz_entry.zig + src/tests/fuzz_main.zig (packet parsers, frame readers) | local; CI smoke = gap (see FUZZING_REPORT) |
| Load | E2-STRESS-001 (2× capacity flood through real queue) + soak windows | EVIDENCE_INDEX |
| Security | pipe/UDP auth negatives, permission negatives, SDDL checks, secret scan | CI |
| Recovery | reconnect cycles, service restart, rotation-on-cap, soak reboot-void guard honesty | E5 windows |

## E2E workflow bound by correlation (Lead 5.1)
Capture → pipe → validate → queue → detect → alert → evidence → integrity check
→ operator view. Steps share event/correlation IDs (canonical event + trace
identity); the joined-evidence proof is tools/incident_timeline.py (live: 2,095
rows joined from aegis_core.ndjson + alerts.ndjson).

## Coverage targets (Lead 5.2)
Numbers measured and published in TEST_COVERAGE_REPORT.md. Coverage is treated
as a hygiene signal, not a correctness proof — test-case quality is enforced by
assertion-level honesty ratchets (scope ratchet, seam disposition, golden pins).

## Hygiene rules (repo law, AGENTS.md)
1. No import-time host effects (subprocess import probe)
2. No test writes to tracked tree state (tmp/scratch only; producer-owned stamps exempt)
3. One schema, N codecs — wire changes update all codecs + shared vectors in the SAME patch
