# TAMPER_DETECTION_TEST.md — Phase 3 deliverable (Lead 3.2)

**Head:** `9c7ff59` · Executable: `python -m pytest tests/forensics/ tests/brain/test_brain_udp_auth.py tests/lab/test_phase8_lab_scenarios.py -q`

## The six tamper scenarios (plan §3.2) → where each is tested

| # | Tamper simulated | Test | Verdict path |
|---|---|---|---|
| 1 | Evidence modified after storage | test_forensic_evidence_graph.py (record mutation flips re-derived hash → chain verdict fails) | replay reports integrity FAIL |
| 2 | Evidence record deleted | sequence-gap detection in replay (test_t12_forensics_replay.py) | gap = chain-break verdict |
| 3 | Records reordered | sequence audit binds order; reorder breaks chain linkage | integrity FAIL |
| 4 | Timestamp edited | timestamp is inside the hashed record body | mutation → FAIL (same path as #1) |
| 5 | Wrong key used | FORENSIC-HMAC-001: HMAC verify with non-chain key fails; key locked after first append (swap refused) | keyed verify FAIL + refusal logged |
| 6 | Chain severed | chain-break injection (lab scenario suite + graph tests) | detect + report, never silent |

## Fail-honest rule
All six paths end in an explicit integrity verdict surfaced through
`aegisctl forensics` / health `integrity` field — the system never suppresses
a failed verification (No Silent Failure, plan §5).

## Result (current HEAD)
All executable suites green (1,729-test run 2026-12-15; forensics subset included).
