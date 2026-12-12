---
name: Bug report
about: Report a defect in the AEGIS NIDS runtime, tooling or documentation
title: ''
labels: bug
assignees: ''
---

<!-- Security-relevant? Vulnerability reports must NOT go through public
     issues. See SECURITY.md for the private reporting channel. -->

**Component / layer**
Which part is affected (Zig runtime spine, Go Nose acquisition, C/C++
adapters, Rust PEP, Python brain, TypeScript policy authoring, operator
console, docs/truth artifacts)?

**What happened**
A clear and concise description of the defect.

**Expected behavior**
What you expected to happen.

**Evidence**
For behavioral claims, include the relevant log/evidence excerpt. Do **not**
paste full packet captures, host paths outside the repo, or anything that
identifies your network.

**Scope honesty check**
AEGIS is detection-only / observe-only. If the bug involves a host effect
(blocking, quarantine, termination), state the exact observed behavior —
that would be a scope violation, not a normal bug.

**Environment**
- OS / version:
- How you run AEGIS (source build, release bundle):
- Relevant versions/commits (`git rev-parse HEAD`):

**Additional context**
Anything else that helps reproduce.
