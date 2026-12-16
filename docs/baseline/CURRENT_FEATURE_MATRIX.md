# CURRENT_FEATURE_MATRIX.md — Phase 0 deliverable

**Head:** `9c7ff59` · **Date:** 2026-12-15 · Rule: no claim without an evidence entry

| Capability | Claim | Proof | Level | Status |
|---|---|---|---|---|
| Packet capture (Npcap, Go) | acquisition only, evidence-framing | FLOW_MAP 1-4; live: 4.29M packets, 0 drops | E5 | PROVEN |
| Signature detection (30 rules, Zig Aho-Corasick) | single detection tier | golden FNV table + 16 contract-pin tests; live detections 59,102 | E2+E5 | PROVEN |
| Detection of port scan / SYN anomaly / ICMP flood (live) | measured host path | E5 soak + lab rows (DETECTION_VALIDATION §4) | E5 | PROVEN (rate-path rules) |
| L7 rules (SQLi/XSS/etc.) | **live wire fire proven** | **R9059 fired on real outbound HTTP at E5 (2026-12-16, forensic chain)** + FX fixtures E2 | E1+E2+E5 | **PROVEN (XSS row; family via same automaton path)** |
| Forensic hash chain + CRC + replay | tamper-evident store | tests/forensics/ (chain break detection), live verify | E2+E5 | PROVEN |
| Keyed evidence chain (HMAC) | locked-after-first-append | FORENSIC-HMAC-001 tests | E2 | TESTED |
| Rust PEP evaluation | detection-only, no host effect | AUTHORITY_MAP; grep audit; #25 | E2 | PROVEN (invariant) |
| Multi-source XDR correlation (advisory) | network+host join | live: 128 receipts, 20 incidents | E5 | PROVEN (advisory) |
| Kill-chain escalation bonus | +10 with ESCALATION_BONUS counter | XDR-GRAPH-001 tests | E2 | TESTED |
| Behavioral analytics (per-host EMA) | warmup fail-closed | 8 tests incl. scan-burst | E2 | TESTED |
| IOC intel + provenance | multi-feed + STIX inbound | 9 tests, round-trip w/ taxii_push | E2 | TESTED |
| Multivariate anomaly (Mahalanobis) | score-then-update | wired in enrich(); 9/9 seam tests | E2 | TESTED |
| Incident timeline (joined evidence) | zero-write join | live 2,095 rows; 5 tests | E2+live | PROVEN (tool) |
| Dashboards (egui + HTML) | XDR/queue/enrichment panels | cargo 12 tests; DOM-verified render | E2 | TESTED |
| Queue backpressure honesty | shed real, counted, recover | E2-STRESS-001 (2× 32,768 flood) | E2 | PROVEN |
| Reproducible build | byte-identical ×3 | 02f1f19c | E2 | PROVEN |
| mTLS metrics export | client-cert required | CONSOLE-MTLS-001 | E2 | TESTED |
| 24h soak | zero problems 24.03h | EVI-SOAK-PASS-20261214 (bundle 44d8c01) | E5 | PROVEN (prior bundle) |
| TCP stream reassembly | **NOT production-ready** | PAYLOAD_REASSEMBLY_LIMITATION.md | E1 | **LIMITATION (declared)** |
| Host-effect enforcement | **RETIRED by design** | RETIRE-HOST-EFFECT-001, issue #25 | E2 | PROVEN (absence) |
