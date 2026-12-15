# SOURCE_CODE_INVENTORY.md — Phase 0 deliverable

**Head:** build source `9c7ff59` · **Generated:** 2026-12-15 · Machine form: `inventory.json` + `reference_map.json` (truth-gated)

## Source tree by ownership (LANGUAGE_OWNERSHIP, AGENTS.md)

| Path | Language | Role | Active |
|---|---|---|---|
| `src/` | Zig | Runtime fabric: event, flow, dispatcher, detection, correlation, forensics | yes |
| `nose/`, `go/` | Go | Packet acquisition (Npcap), collectors, I/O — no policy | yes |
| `rust-src/` | Rust | Crypto, trust, Ed25519/TLS, detection-only PEP, federation TLS | yes |
| `drivers/` | C/WDK | Minifilter driver (kernel telemetry) | yes |
| `bridge/` | C++ | Python↔native IPC bridge | yes |
| `mouth/`, `shared/` | C/C++ | Wire codecs, shared contracts | yes |
| `brain/` | Python | Tier-2 analytics, advisory enrichment | yes |
| `aegis_dashboard/` | Rust/egui | Operator GUI (companion, not in deploy bundle) | yes |
| `ts_policy/` | TypeScript | Policy authoring + simulation (advisory only) | yes |
| `tools/`, `scripts/` | Python/PS | CLI, ops, evidence generators | yes |
| `docs/`, `analysis/` | Markdown | Current-truth + historical evidence | yes |

## Dead-code disposition
- Legacy root `lib.rs`: REMOVED (pre-commit check enforces empty)
- `scripts/run_22rules_kit.py` and legacy lab kits: **Deprecated, kept** — producer-owned evidence generators cited by older matrix rows
- No orphan binary artifacts tracked (pre-commit check: empty)

## Execution-path proof (not just presence)
Every component above appears in at least one of: `runtime_manifest.json` (canonical entrypoints), FLOW_MAP.json steps, or the EVIDENCE_INDEX (484 entries). Components not reachable from any flow are classified in `inventory.json` (SUPPORT/DOCS tiers), never inside SOURCE tiers.

## The 13-file audit order (Lead §3) — current-HEAD confirmation
Lead's proposed order maps 1:1 to current HEAD:
1-3 `nose/capture.go`, `nose/signature_classifier.go` (evidence-framing only since VERDICT-AUTH-001 — no verdicts), `nose/pipe_writer.go` → present
4 `src/capture/nose_pipe_reader.zig` → present
5 `src/pipeline/event_queue.zig` → present (E2-STRESS-001 tested)
6 `src/pipeline/event_processor.zig` → present
7 `src/detection/signature_engine.zig` → present
8 Detection entry point → `src/main.zig` → `signature_engine` (single tier, CONTRACT pin AC1)
9 `src/pipeline/rule_loader.zig` → present (golden FNV table)
10 Forensic pipeline → `src/forensics/` + hash chain
11 Rust evidence → `rust-src/` (PEP evaluation + integrity)
12 Python analytics → `brain/` (windows_brain.py + enrichment seam)
13 Operator interface → `tools/aegisctl.py` + both dashboards
