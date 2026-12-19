# ARCHITECTURE — AEGIS NIDS Windows

This is a pointer index; normative architecture/contracts live in:

- Machine-readable current truth: `SYSTEM_MAP.json`, `FLOW_MAP.json`, `AUTHORITY_MAP.json`, `CONTRACT_MAP.json` (verify stamps with `python tools/truth.py verify`).
- Architecture records: [`docs/architecture/ARCHITECTURE_CANONICAL.md`](docs/architecture/ARCHITECTURE_CANONICAL.md), [`docs/architecture/ARCHITECTURE-TRUTH.md`](docs/architecture/ARCHITECTURE-TRUTH.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (marked historical/superseded).
- Technical working specification: [`TECHNICAL_SPECIFICATION.md`](TECHNICAL_SPECIFICATION.md).
- Plan / log / tasks: [`PROJECT_PLAN.md`](PROJECT_PLAN.md), [`DEVELOPMENT_LOG.md`](DEVELOPMENT_LOG.md), [`TODO.md`](TODO.md).
- Scope and status authority: [`docs/SCOPE.md`](docs/SCOPE.md), [`release/release-status.json`](release/release-status.json).

**Boundary summary:** detection-only / observe-only; no production host effect; Zig runtime spine, Go Nose acquisition, C/C++ Windows adapters, Python Brain analytics, Rust crypto/PEP detection-only evaluation, TypeScript offline policy authoring, Cython measured hot loops only.
