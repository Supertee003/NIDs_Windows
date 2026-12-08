# PATCH-AGGREGATOR-PURGE-001 — Retire unauthenticated in-memory purge API

**PATCH-ID:** AGGREGATOR-PURGE-001
**FLOW-ID:** AGGREGATOR-LOCAL-REST-001
**TARGET HEAD:** records `1e383961a08550d0e95745d442dd81a4c906cadd`; build source `4b93106fe6426c0c7cf8c210682d2539a9de8284`
**FINAL SOURCE HEAD:** `252eaec7a85ffd9bb6dbfe9daa918d7553fc3980`
**TARGET FILES:** `go/aggregator/main.go`, `go/aggregator/server_runtime.go`, `go/aggregator/main_test.go`, `go/aggregator/README.md`, `scripts/aegis_api.py`, `SYSTEM_MAP.json`, `FLOW_MAP.json`, `tests/security/test_map006_runtime_truth.py`, `EVIDENCE_INDEX.json`, `release/release-status.json`, `docs/SCOPE.md`, `docs/PROJECT-COMPLETION-PLAN.md`, this record and regenerated truth artifacts
**TARGET SYMBOLS:** `Server.handlePurge`, REST mux `/api/purge`, `AegisAPI.purge_old_alerts`, aggregator component/flow description
**IN-SCOPE:** Remove the unauthenticated remote purge capability while retaining automatic internal retention cleanup; make the retired route fail explicitly and prove it cannot mutate alerts. Reconcile current API docs and maps.
**OUT-OF-SCOPE:** Authentication redesign, aggregator service installation/lifecycle, historical signed release snapshots, daemon or host changes, soak, release gate changes.
**CONTRACT IMPACT:** `/api/purge` becomes an explicit retired endpoint (410 Gone); in-process retention remains automatic at the existing age.
**ABI IMPACT:** None.
**AUTHORITY IMPACT:** Removes unauthenticated local HTTP authority to delete in-memory alert data. No new authority.
**STATE IMPACT:** External requests no longer mutate alert state; scheduled internal retention continues.
**TEST IMPACT:** Go handler regression proves response and non-mutation; current map regression pins the route retirement and internal cleanup separation.
**EVIDENCE IMPACT:** E2 source/unit evidence only; no deployed service or Windows E5 claim.

## Old flow → new flow

**Old:** any process able to connect to loopback could POST arbitrary `max_age_hours` to `/api/purge` and delete in-memory alerts without authentication.

**New:** `/api/purge` returns 410 without reading request input or touching alert state. The aggregator's existing internal retention loop remains responsible for cleanup.

## Invariant

Only the aggregator's internal retention policy can purge alerts; HTTP callers cannot mutate in-memory alert data.

## Verification

- `cd go/aggregator && go test ./...`: PASS.
- `python -m pytest tests/security/test_map006_runtime_truth.py tests/runtime/test_aggregator_entrypoints.py -q`: PASS, 17 tests; this includes Go vet for the default build tag.
- `git diff --check`: PASS.
- Windows service tag and installed service behavior: NOT RUN; no host operations.
- Evidence level: E2 source/unit proof only.

## Rollback

Revert this patch transaction to restore the old unauthenticated route; doing so reopens the issue.

## Remaining risk / open blockers

The optional aggregator remains loopback-only and unauthenticated for read-only alert/status endpoints. Service install/lifecycle and complete Phase 1 census remain open.

## Completion gate

PASS at E2. Source committed as `252eaec`; `python tools/rebuild_truth.py` and `python tools/truth.py verify` pass at this source. Release status and the project completion plan are rebaselined to the same source. Windows service and current-head E5 remain NOT_PROVEN.
