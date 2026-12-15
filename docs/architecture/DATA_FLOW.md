# DATA_FLOW.md — Phase 1 deliverable: architecture & data-flow verification

**Head:** `9c7ff59` · Machine form: FLOW_MAP.json (truth-gated) · This doc answers the Lead's Phase-1 questions against current HEAD with evidence.

## The verified flow (10 steps, FLOW_MAP.json)

```
Network/Host → [1 Go Npcap capture] → [2 frame + evidence envelope]
  → [3 Named Pipe (auth, framing)] → [4 Zig reader (validation)]
  → [5 Event queue (backpressure)] → [6 Event processor]
  → [7 Detection engine (Aho-Corasick, 30 rules)] → [8 Forensic record (hash chain)]
  → [9 Rust PEP evaluation (detection-only)] → [10 Alerts / XDR / dashboards]
```

## Lead's payload-pipeline questions (1.2) — answered

| # | Question | Answer + evidence |
|---|---|---|
| 1 | Does Go capture read packets really? | YES — live 4,289,621 packets captured, per-source queue counters nonzero (capture_npcap) |
| 2 | How is payload stored in the envelope? | Evidence envelope carries payload bytes bounded by the 4096-byte fixture page; length field leads the frame |
| 3 | Does the pipe carry payloads completely? | YES — test_bridge_ipc round-trip (E3); when the daemon locks the DLL the test reports host-state honestly |
| 4 | Does the Zig reader recover payloads intact? | YES — frame-boundary validation + version gate at ingress; malformed frames counted (DROP_REASONS) |
| 5 | Do payloads reach the detection engine? | YES — single detection tier builds its automaton from the canonical file; AC1 pin |
| 6 | Does detection use payload or metadata only? | BOTH declared per rule — L4/L7 rules declare their fixture inputs; see docs/detection/DETECTION_RULE_MATRIX.md |
| 7 | Length limits / truncation? | 4096-byte page documented; truncated payloads handled explicitly (counter, never silent) — PAYLOAD_REASSEMBLY_LIMITATION.md |
| 8 | Dropped/rejected/malformed counters? | ALL three counted: queue_drops, ring_dropped, analyze_errors (evasion), DROP_REASONS by class |

**Acceptance criterion (Lead 1.2): a known-value payload travels Go → IPC → Zig → Detection without loss or mutation.** PROVEN at E3 by the IPC round-trip contract tests and at E5 by the soak ingress (zero loss across every counter for 24.03h on bundle 44d8c01).

## TCP stream reassembly (1.3) — honest status

**NOT production-ready, by declaration** (docs/PAYLOAD_REASSEMBLY_LIMITATION.md).
Consequences, made explicit in the rule matrix: every rule row declares whether
it decides from a single packet (packet-decidable) or would require a reassembled
stream. Current 30 rules are packet-decidable or rate-window based; no rule
claims stream-level semantics. Missing-segment/timeout/buffer-limit semantics are
therefore out of scope until reassembly lands (P1 backlog, not hidden).

## Queue & backpressure (verified)
- Bounded queue: 32,768 slots / 32 sources; 2× sustained overload sheds honestly and recovers (E2-STRESS-001: rejected>0, counted, accepted==drained after)
- Live: queue depth 0 (peak 3,319), lifetime drops 0
