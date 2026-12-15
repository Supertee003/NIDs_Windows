# EVIDENCE_INTEGRITY_SPEC.md — Phase 3 deliverable

**Head:** `9c7ff59` · Machine evidence: tests/forensics/ (chain, replay, pagination)

## Integrity fields of every forensic record (Lead 3.1)

| Field | Implementation | Verified by |
|---|---|---|
| Hash | SHA-256 (Zig std + ring::digest on the Rust side — hand-rolled table deleted this cycle, CRYPTO-STD-PRIMITIVE-001) | golden vectors; build reproducibility |
| HMAC authentication | FORENSIC-HMAC-001: keyed chain via `configs/forensic_chain.key`; state locked-after-first-append (key swaps after genesis are refused); zero-key = legacy compatibility mode, flagged in output | unit tests (lock + refuse paths) |
| Hash chain | per-record chain hash binding previous record | tests/forensics/test_t12_forensics_replay.py |
| Sequence number | monotonic record sequence; gap = chain-break verdict | replay verification |
| Event timestamp | capture timestamp carried through the canonical event | CANONICAL_EVENT golden vectors |
| Source identification | per-source queue ordinals + record source fields | FLOW_MAP |
| Evidence version | wire version gate at ingress (bad-version drop counted) | tests/brain/test_canonical_event_v3.py |
| Evidence verification | replay re-derives hashes and compares; `aegisctl forensics` exposes it | E5 live (integrity verdict in snapshot) |

## Design invariant
Detection-only authority: the evidence store never feeds a host effect; it is
append-biased, rotation-aware, and readable for replay without trusting the
writer's claims (recompute-from-bytes discipline).
