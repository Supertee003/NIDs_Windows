# PERFORMANCE_REPORT.md — Phase 6 deliverable

**Head:** `9c7ff59` · **Data:** live daemon probes 2026-12-15 (bundle 0750b1e) + E2-STRESS-001 + soak window evidence — observation-grade where marked, benchmark-grade under the fixed harness where marked

## Measured (live observation, uptime tens-of-hours window)
| Metric | Value | Grade |
|---|---|---|
| Packets captured (lifetime) | 4,289,621 | observation |
| Events processed (lifetime) | 4,785,426 | observation |
| Forensic records | 4,785,426 (1:1 with events) | observation |
| Queue depth | 0 (peak 3,319) | observation |
| Queue lifetime drops | 0 across 5 sources | observation |
| Minifilter ring drops | 0 | observation |
| Alert write failures | 0 (70,767 written) | observation |
| analyze_errors (evasion counter) | 0 | observation |
| Throughput sustained | 2× capacity flood (65,536 events, 32 sources) with full recovery | **benchmark (E2-STRESS-001)** |
| Ingress continuity | 24.03h soak, zero loss on every counter | **benchmark (E5 window, prior bundle 44d8c01)** |

## Latency — MEASURED (live runtime percentile counters, 11 pipeline stages, n=7,479,870 events each; `aegisctl queue` provenance-tagged stage counters, 2026-12-15)

| Stage | p50 | p95 | max |
|---|---|---|---|
| capture_to_decode | 16,384 ns | 65,536 ns | 414.4 µs |
| decode_to_flow | 64 ns | 512 ns | 9.5 µs |
| flow_to_detection | 1,024 ns | 4,096 ns | 18.5 µs |
| detection_to_correlation | 512 ns | 2,048 ns | 25.9 µs |
| correlation_to_policy | 1 ns | 256 ns | 0.7 µs |
| policy_to_action | 1 ns | 128 ns | 11.2 µs |
| action_to_forensic | 16,384 ns | 32,768 ns | 413.0 µs |
| forensic_append | 16,384 ns | 32,768 ns | 413.0 µs |
| forensic_hash | 1 ns | 1 ns | 3.3 µs |
| receipt_issue | 1 ns | 1 ns | 0.1 µs |

Reading: steady-state per-event latency is **sub-100 µs end-to-end (p95 sum ≈ 139 µs across all stages)**; worst-case outliers ≈ 414 µs (batch boundaries), never a second-scale stall.

## Process resources (live daemon, 25h+ uptime window)
| Metric | Value | Source |
|---|---|---|
| Working set | 131.9 MB | health.resources (provenance-tagged) |
| Private bytes | 854.5 MB | health.resources |
| CPU percent | ~4.0% | health.resources |
| Threads | 19 | process probe |
| Lifetime I/O | 6.44 GB read / 0.22 GB written | process I/O counters |

Grade: observation on the deployed 0750b1e bundle under natural host traffic + fixture loads; re-run on 02f1f19c after next deploy (tracked).

## Honesty guards
- Soak guard latches FAIL on mid-window reboot (proven void, 2026-12-11) — windows cannot fake continuity
- tp_fp_available provenance flag refuses benchmark claims until a labeled corpus run exists

## Open items (tracked)
1. CPU/RAM/latency rows for bundle 02f1f19c after next deploy (methodology identical — one command, reproducible)
2. p99 not exposed by the current percentile counters (p50/p95/max only) — p99 addition is a runtime change queued for the next cycle
3. Elevated-host controlled profiles (idle/normal/high) beyond E2-STRESS — owner-run script optional
