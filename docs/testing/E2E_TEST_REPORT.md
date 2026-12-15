# E2E_TEST_REPORT.md — Phase 5 deliverable (Lead 5.1)

**Head:** `9c7ff59` · The plan's 9-step E2E workflow, proven step by step

| Step | Proven how | Level | Result |
|---|---|---|---|
| 1. Generate test traffic | lab scripts (REFUSE-guarded) + soak natural traffic | E5 | PASS |
| 2. Go capture receives | live counters: 4,289,621 packets, per-source breakdown | E5 | PASS |
| 3. Events traverse Named Pipe | test_bridge_ipc round-trip (E3); SDDL + auth negatives | E3+E5 | PASS |
| 4. Zig validates | wire-version gate, frame-boundary validation, DROP_REASONS counted | E2 | PASS |
| 5. Detection engine processes | single-tier automaton, 30 rules, golden FNV table | E2 | PASS (16/16 contract pins) |
| 6. Detection alert created | live detections 59,102; alerts.ndjson writer (70,767 written, 0 failed) | E5 | PASS |
| 7. Rust evidence recorded | forensic records 4,785,426 = events 1:1; PEP receipts | E5 | PASS |
| 8. Evidence integrity checked | `aegisctl forensics` chain verdict + `xdr verify` replay | E5 | PASS (continuous) |
| 9. Operator sees + reviews | aegisctl alerts/incidents + both dashboards + timeline join (2,095 rows) | E2+E5 | PASS |

## Correlation-ID linkage (plan requirement)
Steps 1-9 share event/correlation identity: canonical event IDs + trace IDs;
the joined timeline groups by `incident_id`/`trace_id`/`rule_id` and cites the
source file per row — an investigator can walk from alert to raw evidence rows
without trusting narrative.

## Soak as the long-run E2E
e5-soak-20261212 (bundle 44d8c01): 24.03h, zero problems, zero drops on every
counter, honest reboot-void guard demonstrated earlier (e5-soak-20261211 latched
FAIL on a mid-window reboot — the guard refuses to fake a pass).
