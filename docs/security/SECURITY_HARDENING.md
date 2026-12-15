# SECURITY_HARDENING.md — Phase 4 deliverable (Lead 4.1-4.3)

**Head:** `9c7ff59` · Companion: docs/security/THREAT_MODEL.md (attack surface model)

## Windows service & process hardening (4.1) — verified live
| Control | State | Evidence |
|---|---|---|
| Service permissions (AegisNids) | SCM-managed; bounded stop proven (3.1s/4.6s/4.6s, pipe RELEASED each round) | #72 SCM evidence |
| Minifilter SDDL / altitude pin | pinned `2db4e7e3…` in preflight; service ACL checked | admin-evidence preflight-postboot |
| Named pipe ACL | SDDL-hardened; unauthorized clients refused (udp/pipe auth tests) | tests/brain/test_brain_udp_auth.py |
| Privileges | detection-only authority model — no component authorizes a host effect (#25) | AUTHORITY_MAP.json |

## IPC attack surface (4.2) — tested
Unauthorized client (refused + counted) · malformed frame (ingress validation + DROP_REASONS) ·
oversized frame (bounded pages) · replayed message (auth/nonce discipline) · connection flood
(rate discipline) · disconnect/reconnect (reconnect cycles proven in E5) · backpressure
(E2-STRESS-001 shed-honestly).

## Cryptography (4.3) — per-primitive audit
- Key generation: forensic chain key = owner-generated file; **locked after first append** (swap refused)
- HMAC: `HmacSha256` over the record body; verification failure = explicit integrity verdict
- Constant-time comparison: Rust-side verification paths (ring primitives)
- Secure randomness: ring (runtime), no custom RNG anywhere
- Algorithm selection: SHA-256 family only; hand-rolled primitive table DELETED (ring::digest) this cycle
- Failure handling: keyed-verify failure never fails open — verdict is FAIL and it is surfaced

## Dependency security (4.4)
See docs/security/SBOM.json + docs/baseline/DEPENDENCY_AUDIT.md — pip-audit 0 vulns,
npm 0, ring 0.17.14 patched, secret scanning clean (CI gate).
