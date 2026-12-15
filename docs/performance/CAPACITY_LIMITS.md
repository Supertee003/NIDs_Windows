# CAPACITY_LIMITS.md — Phase 6 deliverable (plan §6.2 requirement)

**Head:** `9c7ff59` · Declared limits, each with its proof and its policy

| Limit | Value (declared) | Proof | Behavior at limit |
|---|---|---|---|
| Event queue | 32,768 slots / 32 sources | src/pipeline/event_queue.zig; E2-STRESS-001 | bounded reject; every rejection counted (queue_drops); recovery proven |
| Sustained overload survival | 2× capacity (65,536 events) | E2-STRESS-001, 3 rounds | shed → count → drain → full admission restored (accepted == drained) |
| Fixture page | 4,096 bytes/payload | parsers + PAYLOAD_REASSEMBLY_LIMITATION | truncation explicit, never silent |
| Anomaly log | hard size ceiling → rotation (bounded backups) then shed-if-unwritable | write_anomaly_log cap path; log_size_cap drops counted | rotate-first, shed-last, counted |
| Ring buffer (minifilter) | kernel ring; drop counter exposed | live ring_dropped = 0 across soak + ops | drops counted, surfaced in health + dashboards |
| Latency ceiling | **not yet profiled** under fixed profiles | BENCHMARK_METHODOLOGY §open | — declared unknown, not guessed |
| TCP stream reassembly | **absent by declaration** | PAYLOAD_REASSEMBLY_LIMITATION.md | packet-decidable rules only |

## Drop policy (plan: must be explicit)
Order of sacrifice under overload: (1) non-critical queue admissions shed with
counting, (2) anomaly-log rotation before shedding findings, (3) NEVER drop:
detections already made, forensic chain records, or the counters themselves.
Loss is made visible, never hidden: every drop class appears in health JSON and
on both dashboards.
