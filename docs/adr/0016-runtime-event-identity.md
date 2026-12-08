# ADR-0016 — Zig assigns runtime event identity at admission

**Status:** Accepted

AEGIS has multiple independent event-number counters, some producers submit zero, and the persisted alert/evidence projections expose a bare `event_id` used by operator lookup and feedback. Treating producer counters as one global ID creates collisions, while stamping only zero values leaves collisions in place. Therefore Zig assigns a fresh monotonically increasing `event_id` to every event admitted to the pipeline; the upstream number is retained separately as optional `source_event_id`, and acquisition replay identity remains in the producer provenance tuple.

The ID is unique within one daemon process lifetime. Persisted projections must carry a generated `runtime_id` and be joined by `(runtime_id, event_id)`, including CLI/dashboard/feedback lookups. The canonical wire layout stays frozen; `CanonicalEvent.event_id` on a transport frame is a source event ID until Zig admission. Rust PEP receives the Zig-assigned ID and remains detection/evidence-only. A zero or duplicate upstream ID cannot become the persisted runtime key.

## Considered options

- **Use one existing counter for every producer:** rejected because Go Nose and Windows/native producers run in separate processes and cannot share a process-local atomic counter.
- **Use `(source, event_id)` as the global key:** rejected because multiple producers may share a source class and source-local counters restart; the existing operator projections also omit a universally applicable producer namespace.
- **Persist the Nose v3 tuple as the event ID:** rejected because legacy v1/v2 and host sensors do not carry that tuple, and capture sequence is intentionally defined as distinct from the base event ID.

## Consequences

- The single queue admission path must allocate the runtime event ID for every accepted event, not just zero-valued events.
- The pre-admission number is kept only as `source_event_id`; v3 producer identity remains independently validated and preserved.
- JSON record schemas add `runtime_id` and `source_event_id` compatibly; CLI and dashboard event selection must use the composite event key and detect ambiguous legacy lookups.
- The frozen 109/133-byte event layout and all codec offsets remain unchanged. Update the cross-language contract documentation and vectors only if a byte-level change is later proposed.
- A random 128-bit runtime ID is generated once before worker startup. It is a correlation namespace, not an authentication credential.
- Legacy records without `runtime_id` remain readable but cannot be joined unambiguously across daemon generations; readers must label them legacy and require disambiguation when multiple matches exist.
