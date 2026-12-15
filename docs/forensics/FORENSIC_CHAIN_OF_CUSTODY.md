# FORENSIC_CHAIN_OF_CUSTODY.md — Phase 3 deliverable (Lead 3.3)

**Head:** `9c7ff59` · Lifecycle stages with the control that protects each

| Stage | Mechanism | Custody control |
|---|---|---|
| 1. Collection | Go capture → evidence envelope at acquisition; verdict-authority stripped at ingress (VERDICT-AUTH-001) | acquisition cannot author verdicts; counters prove flow |
| 2. Normalization | canonical event schema (versioned wire v2/v3; staged wire_v2.md) | one schema, N codecs pinned by shared vectors |
| 3. Storage | hash-chained records (SHA-256 + CRC), bounded page fixtures | chain continuity checked on append |
| 4. Integrity verification | replay re-hash + sequence audit (`aegisctl forensics`) | recompute-from-bytes; verdict survives writer compromise |
| 5. Correlation | XDR advisory graph (network+host joins, receipts) | read-only joins; receipts recorded 128 live |
| 6. Retention | logs under D:\AEGIS\logs; rotation via bounded backups; **never deleted by tooling** (uninstall script preserves logs explicitly) | retention = owner decision |
| 7. Export | stix_export.py (advisory mapping), soc_dashboard_export.py (read-only, zero tree writes) | exporters fail if they would mutate tracked state (tests pin this) |
| 8. Audit trail | every custody-relevant action is itself an evidence-indexed event | EVIDENCE_INDEX.json (484 entries, CI-gated) |

## Source provenance (Lead's forensic requirement)
Hash chains prove integrity *after* genesis, not trustworthiness *at* genesis.
AEGIS addresses origin with: acquisition-tier verdict stripping (host telemetry
cannot be pre-judged), per-source counters, keyed HMAC genesis (optional
`configs/forensic_chain.key` — possession of the key is the trust anchor),
and access control at the named-pipe boundary (SDDL-hardened; see
docs/security/SECURITY_HARDENING.md).
