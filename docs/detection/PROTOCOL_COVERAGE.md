# PROTOCOL_COVERAGE.md — Phase 2 deliverable (Lead 2.4)

**Head:** `9c7ff59` · Levels declared per plan; TLS position stated explicitly.

| Level | Protocol | Coverage | Evidence |
|---|---|---|---|
| L2 | Ethernet | Captured + framed (Npcap default path) | FLOW_MAP 1-2; live 4.29M packets |
| L2 | VLAN / QinQ | **Supported** — QinQ unwrap landed (`cce04ce`); E5 re-qualification rides next soak window | AGENTS.md kernel/network items |
| L3 | IPv4 | Full parse path | golden vectors; live |
| L3 | IPv6 | Full parse path | golden vectors; live XDR entities (v6) |
| L3 | ICMP | Rate-window detection (R9002) | E5 lab 15/15 |
| L4 | TCP | Packet-decidable + rate windows; **stream reassembly NOT production-ready** (declared) | PAYLOAD_REASSEMBLY_LIMITATION.md |
| L4 | UDP | Packet-decidable | golden table |
| L7 | DNS | Query-vector detection | E2 + lab |
| L7 | HTTP | Payload fixtures (SQLi/XSS/traversal/RFI family) | FX-01..FX-04 (E1+E2) |
| L7 | TLS | **Metadata only** (SNI/size/timing family) — no plaintext inspection; see below | this doc |

## TLS inspection position (required statement)
AEGIS performs **TLS metadata observation, not decryption**. Seeing metadata is
not equivalent to plaintext payload inspection; no rule claims TLS-cleartext
visibility. Consequences are carried in the rule matrix: L7 payload rules are
tested with cleartext fixtures only. This limitation is by design (no
MITM/interception in a detection-only product).
