# Historical / development-context documents — index

These handoff, audit, status and plan files are useful development history
but are **not** source of truth for the current product. They now live under
[`docs/historical/`](.) and are indexed here.

- [`AEGIS_4_PHASE_COMPLETION_STATUS_2026-09-26.md`](AEGIS_4_PHASE_COMPLETION_STATUS_2026-09-26.md)
- [`AEGIS_BACKEND_FRONTEND_STABILIZATION_PLAN_2026-09-25.md`](AEGIS_BACKEND_FRONTEND_STABILIZATION_PLAN_2026-09-25.md)
- [`AEGIS_CURRENT_SYSTEM_AUDIT_2026-09-27.md`](AEGIS_CURRENT_SYSTEM_AUDIT_2026-09-27.md)
- [`AEGIS_DEEP_SYSTEM_HEALTH_AUDIT_2026-09-27.md`](AEGIS_DEEP_SYSTEM_HEALTH_AUDIT_2026-09-27.md)
- [`AEGIS_DEVELOPMENT_HANDOFF_ADDENDUM_2026-09-27.md`](AEGIS_DEVELOPMENT_HANDOFF_ADDENDUM_2026-09-27.md)
- [`AEGIS_FULL_PRODUCTION_SENSOR_HANDOFF_2026-09-27.md`](AEGIS_FULL_PRODUCTION_SENSOR_HANDOFF_2026-09-27.md)
- [`AEGIS_KERNEL_NIDS_DEEP_HANDOFF_2026-09-27.md`](AEGIS_KERNEL_NIDS_DEEP_HANDOFF_2026-09-27.md)
- [`AEGIS_KERNEL_NIDS_PRODUCTION_REANALYSIS_HANDOFF_2026-09-27.md`](AEGIS_KERNEL_NIDS_PRODUCTION_REANALYSIS_2026-09-27.md)
- [`AEGIS_RECOVERY_HANDOFF_RETURN_TO_NORMAL_2026-09-27.md`](AEGIS_RECOVERY_HANDOFF_RETURN_TO_NORMAL_2026-09-27.md)

Authoritative current surfaces instead:

| Subject | Current source |
|---|---|
| Product scope | [`docs/SCOPE.md`](../SCOPE.md) |
| Status / release board | [`release/release-status.json`](../../release/release-status.json) |
| Agent entry point | [`AI_CONTEXT.md`](../../AI_CONTEXT.md), [`docs/START-HERE.md`](../START-HERE.md) |
| Architecture | [`docs/architecture/DIAGRAMS.md`](../architecture/DIAGRAMS.md) |
| Verification | [`docs/portfolio/VERIFICATION_SUMMARY.md`](../portfolio/VERIFICATION_SUMMARY.md) |
| Detection matrix | [`docs/portfolio/DETECTION_MATRIX_CURRENT.md`](../portfolio/DETECTION_MATRIX_CURRENT.md) |
| Evidence | [`EVIDENCE_INDEX.json`](../../EVIDENCE_INDEX.json) |
| Phase 0 rebuild report | [`analysis/current-head/PHASE_0_TRUTH_REBUILD_REPORT.json`](../../analysis/current-head/PHASE_0_TRUTH_REBUILD_REPORT.json) |

## Move record

The root-level copies were moved under [`docs/historical/`](.) and
`PHASE_0_TRUTH_REBUILD_REPORT.json` moved under
[`analysis/current-head/`](../../analysis/current-head/PHASE_0_TRUTH_REBUILD_REPORT.json)
by patch `HISTDOCS-ROOT-MOVE-001`; the machine maps, the doc-truth tests
and pointer references were updated together and re-verified
(`python tools/truth.py verify` TRUTH_VALID).
