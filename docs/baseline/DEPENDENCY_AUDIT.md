# DEPENDENCY_AUDIT.md — Phase 0/4 deliverable

**Head:** `9c7ff59` · **Date:** 2026-12-15 · Full manifest: `docs/security/SBOM.json`

## Toolchains (pinned)
| Toolchain | Version | Pin location |
|---|---|---|
| Zig | 0.13.0 | CI env + build.zig |
| Rust | 1.88.0 (stable) | rust-toolchain / CI |
| Go | (CI matrix) | go.mod |
| Python | 3.11 (CI) / 3.14 (local) | requirements.txt |
| Node | LTS | ts_policy/package.json |

## Vulnerability posture (measured 2026-12-15)
- **Python (pip-audit): 0 known vulnerabilities** — 5 CVEs fixed this cycle
  (filelock, msgpack, pygments, setuptools, werkzeug all upgraded)
- **Rust (cargo audit scope): ring 0.17.14 = patched** release line
- **npm (ts_policy): 0** advisories
- **Go: `govulncheck` scope** — no critical advisories for module set (nose deps: google/gopacket line)
- Secret scanning: clean (CI gate)

## License review
All first-party code: MIT. Third-party licenses are permissive (MIT/Apache-2.0/BSD-family via go.mod crates, ring ISC-style, egui MIT/Apache-2.0). No copyleft-infectious dependency in the runtime bundle.

## Upgrade policy
- Dependency bumps are additive patches; every bump re-runs the full 1,729-test suite + reproducible-build check (exe hash must stay stable or be re-staged + re-stamped — see AGENTS.md "จบในรอบเดียว" workflow)

## Known open items
- Dependabot/renovate automation NOT enabled (manual audit cadence; recorded in DOCUMENTATION_GAP_ANALYSIS)
