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

## Latency
p50/p95/p99 processing latency: the runtime exposes a latency snapshot via
`aegisctl queue` (bounded snapshot); the formal p50/p95/p99 table under the
fixed load profiles is the open item in BENCHMARK_METHODOLOGY §open (needs the
elevated benchmark script on a quiet host). Not claimed.

## Honesty guards
- Soak guard latches FAIL on mid-window reboot (proven void, 2026-12-11) — windows cannot fake continuity
- tp_fp_available provenance flag refuses benchmark claims until a labeled corpus run exists

## Open items (tracked)
1. Elevated CPU/RAM benchmark script (owner-run) → fills the CPU/Memory rows
2. Latency percentile table under the 4 profiles
3. Re-run on bundle 02f1f19c after the next deploy (numbers above are the deployed 0750b1e / tested 02f1f19c pair)
