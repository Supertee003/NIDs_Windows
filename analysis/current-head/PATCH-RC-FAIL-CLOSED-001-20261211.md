# PATCH-RC-FAIL-CLOSED-001 — Release-candidate assembly safety

**Status:** declared; test-first implementation in progress  
**PATCH-ID:** `RC-FAIL-CLOSED-001`  
**FLOW-ID:** `REL-001/002` — source checkout and build artifacts → release candidate tree → digests/manifest  
**TARGET HEAD:** `78b61d3813ad1a92326d283d4cae03d7315594cc`  
**TARGET FILES:** `tools/release_candidate.py`, `tests/release/test_release_candidate_packaging.py`, this patch record  
**TARGET SYMBOLS:** `assemble`, `verify`, candidate input inventory and packaging tests

## Scope

Make release-candidate assembly refuse a dirty checkout, missing required runtime inputs, and an existing candidate output directory. Ensure the signed tree must contain every canonical release binary, including Go Nose and both kernel drivers. Optional test/support artifacts remain separately identified.

**Out of scope:** building, signing, installing, or loading a release; changing the active soak; modifying host state; changing runtime ABI or product authority.

- **Contract impact:** release packaging acceptance criteria only.
- **ABI impact:** none.
- **Authority impact:** none; detection-only/observe-only remains in force.
- **State impact:** local candidate assembly will fail before creating or replacing a candidate when preconditions are false.
- **Test impact:** add isolated tests for dirty source, missing canonical payload, output collision preservation, and required package entries.
- **Evidence impact:** repository E2 only; no Windows E5, signature, or release qualification claim.

## Invariant

A signed candidate is never assembled from uncommitted content, never silently omits a required runtime/driver artifact, and never deletes an existing candidate tree as a side effect of reassembly.

## Verification plan

Run the focused packaging/release tests, `python tools/truth.py verify` after source commit and records rebaseline, plus the full release test subset. Candidate assembly itself is blocked while the current working tree remains dirty; that refusal is expected until every source and records change is reviewed and committed.

## Rollback

Revert only the implementation/test changes for `RC-FAIL-CLOSED-001`. Preserve any pre-existing release trees and do not use `git reset --hard` or `git clean`.

## Remaining blockers

Current source/records changes are already present in the working tree and require review/reconciliation. Owner-held signing material, current-source Windows E5, and final soak remain outside this repository transaction.

## Completion record

To be updated after implementation and verification with final HEAD, exact commands/results, evidence level, residual risk, and gate disposition.
