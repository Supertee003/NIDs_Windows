# BASELINE_AUDIT.md — Source of Truth Audit (Phase 0 deliverable)

**Baseline commit:** `9c7ff598419f23833fe1a90774cd0420562a0465` (build source, ADR-0008)
**Records HEAD at audit:** `671ae93` · **Audited:** 2026-12-15 · **Method:** tools/truth.py + live daemon probes + full test run

## 1. Git history
- 1,949 commits, single-branch `main`, tags: `v1.1`, `v2.0.0`, `pre-integration-7889d99`
- Every truth artifact carries the build source commit; `python tools/truth.py verify` = TRUTH_VALID (source paths clean, ancestor check enforced)

## 2. Component inventory (15 components, SYSTEM_MAP.json)

| Component | Language | Status | Entry point |
|---|---|---|---|
| aegis_nids.exe (runtime spine) | Zig | **Active** | src/main.zig |
| PEP (detection-only policy) | Rust | **Active** | rust-src/lib.rs → aegis_pep.dll |
| Nose (packet acquisition) | Go | **Active** | nose/main.go → aegis-nose.exe |
| ETW / FIM / WFP adapters | C | **Active** | native adapters (3 DLLs) |
| Minifilter driver | C + WDK | **Active** | drivers/ |
| Brain (Tier-2 analytics) | Python | **Active** | brain/windows_brain.py |
| aegisctl (control plane CLI) | Python | **Active** | tools/aegisctl.py |
| aegis_metrics | Python | **Active** | scripts/aegis_metrics.py (mTLS-capable) |
| SOC dashboard | HTML/JS | **Active** | docs/dashboard/soc_dashboard.html |
| egui dashboard | Rust | **Active** | aegis_dashboard/ |
| ts_policy (authoring, advisory) | TypeScript | **Active (advisory)** | ts_policy/ |
| taxii_push / stix_export | Python | **Active (advisory)** | tools/ |
| aegis_bridge (IPC bridge) | C++ | **Active** | bridge/ |
| Cython hotspots | Cython | **Experimental** | brain/cython/ |
| legacy lab kits | Python | **Deprecated (kept for evidence)** | scripts/run_22rules_kit.py |

## 3. Build from clean environment
PROVEN — `zig build` + `cargo build --release` + cmake 3 DLLs + `go build` + reproducible exe
`02f1f19ca8dfa2b49970311c416b665809f299e0bc44d2c85179c4d8644684ec` (byte-identical ×3 consecutive builds).

## 4. No unsupported claims
The claims registry is the EVIDENCE_INDEX.json (484 entries, check_summary gate in CI):
every capability claim resolves to an evidence entry with level E0–E7.

## 5. Blockers
None for build. Release gate blockers are owner decisions only (EV signing, elevated E5 runs) — see docs/release/RELEASE_READINESS_REPORT.md.
