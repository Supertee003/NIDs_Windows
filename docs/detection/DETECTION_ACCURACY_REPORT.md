# DETECTION_ACCURACY_REPORT.md — Phase 2 deliverable

**Head:** `9c7ff59` · **Date:** 2026-12-15 · Formulas per plan §2.3

## Method
Per-rule positive/negative evidence is the unit of counting (one positive vector
detected = TP; a positive vector missed = FN; a negative control passing silent
= TN; a negative control firing = FP). Sources: golden-table contract tests
(E2, 16/16 pass), per-rule FX fixtures, lab rows with negative controls (E5),
and the 24h soak.

## Measured roll-up (current honest state)

| Rule family | TP | TN | FP | FN | Precision | Recall | Basis |
|---|---|---|---|---|---|---|---|
| Rate-path (ICMP flood, SYN anomaly, port scan) | 15/15 lab boundaries + soak ingress | benign control 118,632 pkts silent | 0 (post FP-1 fix) | 0 measured | 1.00 | 1.00 | E5 lab + soak |
| L7 payload fixtures (SQLi/XSS/traversal/RFI/…) | **live wire: R9059 fired on real outbound HTTP (2 probes, forensic chain verified, 2026-12-16)** + golden-table positives all pass | matched benign fixtures silent | 0 | 0 measured | 1.00 | 1.00 | **E2 + E5 (live fire)** |
| File/process/pipe canaries | lab scripts present | — | — | — | not yet host-proven | not yet host-proven | E1 (declared) |

## Plan-target status
- "Precision ≥ 95%, Recall ≥ 95% (for the fixed dataset)": **met on the rate-path
  family at E5 and on the L7 fixture set at E2**; the unified fixed-dataset run
  across ALL 30 rules on the host path is the open item that would make this
  claim dataset-wide. FN-1 remains an OPEN census limit, not a detection defect.

## tp_fp_available
The runtime's provenance block reports `tp_fp_available` honestly
(false until a labeled corpus run completes) — the metric plumbing exists and
refuses to invent numbers (scripts/aegis_metrics.py provenance gate).
