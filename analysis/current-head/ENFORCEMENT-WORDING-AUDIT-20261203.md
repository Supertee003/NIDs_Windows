# ENFORCE-WORDING-001 — active-handler wording audit (detection-only claims)

**PATCH-ID:** `ENFORCE-WORDING-001`  
**FLOW-ID:** `AUTH-EVIDENCE-001`, `CTRL-COMMAND-001`  
**TARGET HEAD:** `a7f9bb8` (records) / build source `0f290e1`  
**FINAL HEAD:** recorded by the commit titled `PATCH-ID: ENFORCE-WORDING-001-20261203`

## Question

Does any active control handler or CLI command claim a WFP/host effect that it
cannot prove with a receipt and a postcondition?

## Audit method

1. Enumerated every handler registered in `src/control/handler_registry.zig`
   (`registerHandler(...)`, 41 entries).
2. Read each handler's success path and refusal path.
3. Read the CLI parser help and the `block` / `enforce` / `quarantine` command
   bodies in `tools/aegisctl.py`.
4. Fixed wording that could be read as a live host effect and pinned it with
   tests.

## Result by handler family

| Family | Handlers | What it actually does | Claim allowed |
|---|---|---|---|
| Read-only inspection | `system_status`, `system_health`, `system_version`, `system_diagnose`, `rules_list`, `rules_show`, `rules_validate`, `events_count`, `events_stats`, `events_tail`, `queue_stats`, `incidents_list`, `incidents_show`, `xdr_list`, `xdr_verify`, `policy_list`, `policy_validate`, `policy_verify`, `policy_simulate`, `forensics_list`, `forensics_show`, `forensics_verify`, `enforcement_status`, `enforcement_simulate`, `enforcement_verify`, `metrics_snapshot`, `logs_tail`, `federation_status` | Reads state or projects posture; `enforcement.simulate` returns `enforced:false`, `host_effect_confirmed:false`, `reason` names `pep_not_invoked` | Observation only |
| Detection config mutation | `rules_reload` | Rebuilds and atomically swaps the per-layer automaton | Detection config only; no host effect |
| Evidence export | `forensics_export` | Writes the retained ring to a file and re-reads it; the re-read digest is the attested hash | File evidence only; postcondition required |
| Observe-only replay | `forensics_replay` | Verifies CRC/hash chain; `events_replayed:0`, `pass:false`, `reason:"pipeline re-execution not performed"` | Integrity verification only |
| Host-effect verbs | `enforcement_block`, `enforcement_quarantine` | Refuse before any gate: `DETECTION_ONLY` / `REFUSED` with an explicit message | No host effect; refusal is the only outcome |
| Filter cleanup | `enforcement_unblock` | Privileged only, needs a non-zero `filter_id` from a receipt, asks the PEP to remove that exact filter, then requires both-direction `ABSENT`; failure returns `ROLLBACK_PENDING` | Removal of an existing receipt filter only; never adds one |
| PEP authorization ceremony | `enforcement_two_person`, `enforcement_approve` | Privileged only; flips PEP authorization policy / records a one-shot approval inside the DLL | Authorization state only; no WFP filter, no packet effect |
| Process lifecycle | `runtime_start`, `runtime_stop`, `runtime_restart`, `daemon_shutdown` | `start` is an idempotent assertion or `RUNTIME_NOT_READY`; `stop`/`restart` return `NOT_IMPLEMENTED`; `shutdown` requests `STOPPING` and the supervisor owns the `STOPPED` postcondition | Process state only; no host effect |

No handler in the active set adds a WFP filter, mutates a packet, or reports a
host effect. `enforcement.block` and `enforcement.quarantine` are already
pinned by inline Zig tests (`B1: ... is refused before any gate`).

## Wording defects found and fixed

| Surface | Before | After |
|---|---|---|
| `aegisctl block --help` | `List block candidates (mutations need the control plane)` | `List local block candidates (mutations are refused: detection-only)` |
| `aegisctl quarantine --help` | `List quarantine candidates (mutations need the control plane)` | `List local quarantine candidates (mutations are refused: detection-only)` |
| `aegisctl enforce --help` | `PEP enforcement state` | `PEP authorization state (detection-only; host effects refused)` |
| `cmd_enforce` docstring | `Show authoritative daemon enforcement status.` | `Show the authoritative daemon authorization status (detection-only).` |

The old text implied the control plane would carry out a mutation. It does not:
`block add` / `quarantine add` return exit 4 with
`status:UNAVAILABLE_NOT_IMPLEMENTED` and write no candidate file.

## Verification evidence

- `python -m pytest tests/security/test_candidate_labels.py -q`: **6 passed**
  (4 pre-existing provenance tests plus 2 new wording pins: the flat help text
  must say `detection-only`, `mutations are refused`, `PEP authorization state`
  and must not say `PEP enforcement state`; `block add` must exit 4 with
  `UNAVAILABLE_NOT_IMPLEMENTED`, print no `BLOCKED`, and create no file).
- Handler enumeration and body review: static inspection of
  `src/control/handler_registry.zig` at build source `0f290e1`.
- Zig source was not changed by this patch; the last full run at this source is
  `zig build test --summary all` **3344/3354 passed, 10 skipped, 8/8 steps**.

## Evidence level and boundary

**E2** (test-pinned wording plus static handler audit). This is a
records/tooling patch: `tools/` and `tests/` are outside the ADR-0008 build
source boundary, so the build source commit does not move. No live control pipe
was queried and no host operation was performed.

## Invariants

- Detection-only posture unchanged: no host-effect path was added or enabled.
- Refusal paths keep their failure codes and messages.
- No control command was removed; only help/docstring wording changed.
- `enforcement_unblock` still cannot add a filter and still requires a receipt
  `filter_id` plus an `ABSENT` postcondition.

## Rollback and remaining risk

Rollback is the four wording edits plus the two tests. Remaining risk: the audit
covers registered handlers and the canonical CLI, not third-party clients or
historical runbooks that still describe enforcement lab procedures (those are
lab-only and already labeled).
