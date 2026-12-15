# FALSE_POSITIVE_REPORT.md — Phase 2 deliverable

**Head:** `9c7ff59` · Register: docs/DETECTION_VALIDATION.md §FP/FN + lab evidence

## Register (current)

| ID | Class | Symptom | Root cause | Remediation | Status |
|---|---|---|---|---|---|
| FP-1 | Permission negative (WFP) | benign host-management traffic class flagged in earlier lab run | rule scope wider than legitimate-path model | scope narrowed + negative control added | **CLOSED at E5** (lab + 24.03h soak clean) |
| FP-controls | benign controls | browsing/DNS control captures | — | 118,632-packet benign control → 0 alerts | PASSING |

## Standing controls
1. Every rule row carries a negative control in DETECTION_VALIDATION
2. Benign-control corpus runs in lab scripts (REFUSE-guarded)
3. mark-fp feedback loop: `aegisctl mark-fp` / `aegisctl fp` (operator-sourced FP telemetry)
4. Soak windows act as long-duration FP detectors: zero spurious escalations in e5-soak-20261212 (24.03h)

## Known open watch items
- L7 fixture rules are tuned on synthetic fixtures; real-world FP rate needs the
  host-path L7 stimulus run (tracked in DETECTION_ACCURACY_REPORT — not claimed)
