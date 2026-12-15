# KNOWN_LIMITATIONS.md — Phase 7 deliverable (Lead 7.1)

**Head:** `9c7ff59` · Declared honestly, each with its design consequence

| # | Limitation | Consequence | Tracked |
|---|---|---|---|
| 1 | **No TCP stream reassembly** — packet-decidable + rate-window rules only | no rule claims stream-level semantics; stream-oriented attacks below packet-decidable signal are out of scope | PAYLOAD_REASSEMBLY_LIMITATION.md (P1) |
| 2 | **No TLS decryption** — metadata observation only | no TLS-cleartext L7 detection | PROTOCOL_COVERAGE.md |
| 3 | **Detection-only authority** — no host effects, ever | "block/drop" config values select PEP evaluation posture/evidence, not host enforcement | AUTHORITY_MAP.json, #25 |
| 4 | Single-host deployment | correlation is host-local (network+host sources on one host); no fleet-wide correlation yet | XDR scope: advisory |
| 5 | Fuzz harness not in CI smoke | local runs only at this time | FUZZING_REPORT status |
| 6 | Zig/Rust branch-coverage tooling absent | coverage measured by test-count evidence + Python line coverage | TEST_COVERAGE_REPORT |
| 7 | L7 rules fixture-proven, not yet host-path proven | DETECTION_ACCURACY_REPORT declares fixture scope | DETECTION_VALIDATION matrix |
| 8 | FN-1 census limit open | measured-host census row remains | DETECTION_VALIDATION §FP/FN |
| 9 | Payload page bounded at 4,096 bytes | larger payloads truncate explicitly (counted) | parsers + E2E report |
| 10 | Release artifacts for current bundle pending owner EV | v1.1 remains latest published release until gates close | RELEASE_READINESS_REPORT |
| 11 | QinQ/decoder production parity rides the next soak window | live E5 re-qualification after next deploy | AGENTS.md kernel/network items |
| 12 | Dependabot-style auto-updates not enabled | manual audit cadence | DEPENDENCY_AUDIT |
