# DETECTION_TEST_PLAN.md — Phase 2 deliverable

**Head:** `9c7ff59` · Execution: `python -m pytest tests/` (1,729 tests) + `zig build test`

## Matrix (Lead 2.2) — every row has positive AND negative evidence

| Category | Positive stimulus | Expected | Negative control | Evidence |
|---|---|---|---|---|
| Port scanning | ≥20-port SYN burst (lab, shipped Wi-Fi path) | Alert | negative control: 118,632 benign packets → 0 alerts | DETECTION_VALIDATION §4 (E5) |
| SYN anomaly | abnormal SYN pattern lab | Alert on condition | benign handshake stream | DETECTION_VALIDATION (E5 rate row) |
| DNS | abnormal DNS query vectors | Alert on condition | benign DNS capture (see FN/FP register) | E2 golden + lab |
| HTTP (L7) | FX-01..FX-04 payload fixtures | Alert per severity | matched benign fixtures in same suite | E1+E2 (golden table) |
| ICMP | flood rate lab 15/15 boundaries | Alert on condition | sub-threshold rate | E5 (R9002 row) |
| DoS pattern | rate-window stimulus | Alert | below-threshold rate | E2+E5 |
| Benign browsing | 118,632-packet benign control | **0 alerts** | — | E5 soak + lab |
| Benign DNS | control capture | **0 alerts** | — | E2 |

## Metrics (Lead 2.3) — formulas and current honest numbers
Defined: TP, FP, TN, FN per the plan; Precision = TP/(TP+FP); Recall = TP/(TP+FN);
F1 = 2PR/(P+R). Current measured values and the FP/FN register:
**FP-1: CLOSED at E5** (WFP permission-negative path; lab + soak clean).
**FN-1: OPEN as a census limit** (original measured-host census; the source half
closed at E2 `493648f`). Per-rule pos/neg test results live in
DETECTION_VALIDATION; the numeric roll-up is docs/detection/DETECTION_ACCURACY_REPORT.md.

## Targets for the fixed test dataset (plan §2.3)
Precision ≥ 95%, Recall ≥ 95%, every rule positive-tested, every rule
negative-tested, no rule proven without evidence. Status: positive/negative
coverage complete at the golden-table + fixture level (E2); ≥95% targets are
gated on the fixed dataset run of the L7 fixture suite on the host path —
tracked, not claimed.

## Execution
- E2: `python -m pytest tests/security/test_detection_contract_pin.py tests/brain/ -q`
- E5: lab scripts with REFUSE guard (scripts/*canary*.py) + soak window
