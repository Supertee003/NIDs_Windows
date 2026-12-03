
## Resolution update — 2026-12-03

The issue-#57 defects were fixed in the existing worktree patch (still uncommitted):

- `_report_schema_problems` now requires the complete scheduled-checker report: all four service states, all six loss counters, `baseline`, `counters_absolute`, and `counters_delta`, with the required nested shapes.
- Missing or malformed `data_integrity` counters are rejected fail-closed rather than treated as an empty object.
- The exclusive-create latch path remains first-writer-wins; the concurrent regression continues to pin the first failure record.

Verification after the fix:

- `python -m pytest tests/tools/test_soak_monitor_guard.py tests/security/test_soak_verdict.py -q` — **29 passed**.
- `python -m py_compile tools/soak_monitor_guard.py` — **passed**.
- PowerShell parser check for `tools/ops_soak_monitor.ps1` — **PS_PARSE_OK**.
- The active soak baseline, release candidate, services, and scheduled task were not modified.

Disposition: issue #57 is source/test-closed locally at E2/E3 support evidence, but the scheduled soak remains `IN_PROGRESS` and no release gate is claimed closed. A commit and any live redeployment still require owner direction.
