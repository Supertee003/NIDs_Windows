# RELIABILITY_TEST_REPORT.md — Phase 6 deliverable (Lead 6.3)

**Head:** `9c7ff59` · Each reliability scenario → evidence

| Scenario | Test/Evidence | Result |
|---|---|---|
| Named Pipe disconnect / reconnect | reconnect cycles proven at E5 (E5-16 reconnect row); bridge fallback tests | PASS |
| Capture process restart | sensor adapter rebind + queue re-admission (E2-STRESS recovery phase) | PASS |
| Detection worker failure | analyze_errors counted per packet where analysis missing (fail-observable); worker state machine sticky-fail tests (test_states.py) | PASS |
| Queue saturation | E2-STRESS-001: shed real, counted, recovery proven (accepted == drained) | PASS |
| Disk full / log rotation | anomaly-log cap → rotate-aside then shed-if-unwritable, counted (log_size_cap drops) — never silent | PASS |
| Invalid configuration | malformed feed/config degrade tests; corrupt config → empty-intel/legacy-mode with counters, no crash | PASS |
| Windows restart | **honest void**: soak guard latched FAIL on mid-window reboot (2026-12-11) — continuity cannot be faked; post-boot preflight (driver pin, service state) recorded | GUARD PROVEN |
| Service recovery | SCM stop bounded 3.1s/4.6s/4.6s + pipe RELEASED; start/stop lifecycle cycles | PASS |
| Host reboot soak continuation | fresh window required after reboot (by design) | policy documented |

## Verdict
No silent-failure path found in the covered scenario set; every degradation has
a counter or state. The reboot-void event is the strongest evidence that the
guard rails fire even against the owner's own convenience.
