# BENCHMARK_METHODOLOGY.md — Phase 6 deliverable (Lead 6, plan §6)

**Head:** `9c7ff59` · Rule: only controlled-environment numbers may be called benchmarks; soak/ops counters are observations, labelled as such.

## What counts as a benchmark here
1. Fixed stimulus profile (defined below)
2. Same host, same daemon bundle (hash recorded)
3. Counters read from the runtime's own provenance-tagged metrics (process_counters, per_boot lifetime)
4. Repeatable: any re-run must reproduce within tolerance or the difference is investigated

## Measurement sources
- `aegisctl queue --json`: per-source pushed/dropped/active + latency snapshot (throughput, drops, queue depth)
- `aegisctl health --json`: counters, data_integrity, analyze_errors
- `aegisctl metrics`: p-latency snapshot fields, alert write failures
- Windows counters for CPU/RAM: owner-run elevated benchmark script (planned; see PERFORMANCE_REPORT §open)

## Load profiles (plan §6.2)
| Profile | Stimulus | Tool |
|---|---|---|
| Idle | ambient traffic only | soak pre-window baseline |
| Normal | host's daily traffic | soak window |
| High load | sustained multi-source ingest | E2-STRESS-001 at 1× capacity |
| Stress | 2× designed capacity sustained | E2-STRESS-001 (32,768 slots × 32 sources, 65,536 events, 3 rounds) |

Declared overload semantics: shed honestly, count every drop, recover fully
(accepted == drained post-flood); drop policy = bounded-queue reject with
DROP_REASONS attribution. Capacity limit: 2× sustained overload survived with
recovery; ceiling beyond that is not yet profiled (see CAPACITY_LIMITS.md).
