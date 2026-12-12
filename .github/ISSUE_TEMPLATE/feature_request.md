---
name: Feature request
about: Propose an improvement to AEGIS NIDS
title: ''
labels: enhancement
assignees: ''
---

**Problem to solve**
What operator or developer problem does this solve? Describe the workflow
today and what is painful about it.

**Proposed behavior**
What should happen instead? Be concrete about inputs/outputs.

**Scope check (required)**
AEGIS is detection-only / observe-only — automatic network blocking, process
termination and host isolation are permanently out of scope
([docs/SCOPE.md](../../docs/SCOPE.md)). Proposals must fit that scope or
explicitly argue for a scope change in a separate discussion first.

- [ ] This fits the detection-only / observe-only scope
- [ ] This does not require a host effect to be useful

**Affected surfaces**
Runtime (Zig), acquisition (Go), adapters (C/C++), PEP (Rust), brain
(Python), policy authoring (TypeScript), operator console, docs.

**Alternatives considered**
Other approaches you evaluated.

**Additional context**
Any references, prior discussions or evidence.
