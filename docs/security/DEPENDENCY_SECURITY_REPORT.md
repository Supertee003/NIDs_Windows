# DEPENDENCY_SECURITY_REPORT.md — Phase 4 deliverable

**Head:** `9c7ff59` · **Audit date:** 2026-12-15 · Method: pip-audit + npm audit + manual crate review + secret scan (CI)

## Results
| Ecosystem | Tool | Critical | High | Medium/Low | Notes |
|---|---|---|---|---|---|
| Python (71 pkgs) | pip-audit | 0 | 0 | 0 | 5 CVEs remediated this cycle: filelock, msgpack, pygments, setuptools, werkzeug |
| Node (ts_policy, 3 pkgs) | npm audit | 0 | 0 | 0 | advisory-only component |
| Rust runtime (104 crates) | manual + ring pin review | 0 | 0 | 0 | ring 0.17.14 (patched line) |
| Rust egui (139 crates) | manual review | 0 | 0 | 0 | companion app, not in deploy bundle |
| Go (33 modules) | govulncheck scope | 0 | 0 | 0 | gopacket line; acquisition-only |
| Zig | std-only | n/a | n/a | n/a | no third-party Zig packages |

## Gate
"No Critical/High unremediated" (plan §4.4 criterion): **MET**.
Secret scanning: clean (CI pre-commit + workflow gates).

## Process
- Dependency changes require: full 1,729-test run + reproducible-build check + SBOM regeneration (this file + SBOM.json)
- Automation (Dependabot) not yet enabled — manual cadence recorded as a gap (DOCUMENTATION_GAP_ANALYSIS §gaps)
