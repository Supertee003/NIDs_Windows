> **SUPERSEDED 2026-11-19 — DO NOT READ AS CURRENT.** Written against build
> source `b955f91` / records `ef728b3`. At release tip `f7ee993`,
> `tools/final_audit.py` performs real detached Ed25519 verification against
> the owner-approved trust anchor and GitHub issue #33 is CLOSED. Current
> truth: `analysis/current-head/CURRENT-STATUS-20261118.md`.

# Release-signature gate crypto bypass — 2026-11-18

**Status (historical):** OPEN — P0 stop-the-line. **Tracking:** [GitHub issue #33](https://github.com/Supertee003/NIDs_Windows/issues/33), related source-baseline issue [#32](https://github.com/Supertee003/NIDs_Windows/issues/32).

## PATCH-ID SIG-VERIFY-RECORD-001

**Flow:** `EVIDENCE-001` — recorded evidence consumed by release decision. **Target source:** `b955f919122fa60480f83cb5b5c1be10b557f0cd`; **records HEAD at audit:** `ef728b3ae74ab9ab4dfc607181972c5bd310db1f`.

### Finding

`tools/final_audit.py::collect_release_facts` copies the signature, embedded public key, algorithm, signed digest, and computed `SHA256SUMS` digest into the gate facts. It does not call a cryptographic verifier or attach a verification result. `evaluate_signature` accepts any non-empty signature/key strings when the digest text matches and the commit/runtime metadata flags are true. It then returns `ok: true` without verifying the signature bytes or checking the key against an owner-approved trust anchor.

The existing positive fixture in `tests/release/test_release_board.py::test_a_fully_evidenced_release_is_shippable` uses placeholder values (`MEUCIQ...` and `ed25519:AAA...`) and is accepted by the release gate. `tools/sign_release.py` has an Ed25519 verification function, but `final_audit.py` does not call it. An embedded key in the same `signatures.json` record is self-declared data, not a trusted root.

## Patch transaction declaration

- **In scope:** record the verified gate flaw; file the mandatory stop-line issue; keep the release gate classified OPEN until crypto verification and trust-root checks exist.
- **Out of scope:** no signing, re-signing, publishing, installation, service restart, driver signing, or selection of a trust key; no release binary is modified.
- **Contract impact:** none in this documentation-only record.
- **ABI impact:** none.
- **Authority impact:** no new signing authority is granted; key selection remains a maintainer decision.
- **State impact:** adds one OPEN release-gate gap to the status index.
- **Test impact:** existing placeholder fixture is used as a negative demonstration of the missing gate check; no new test is added before confirming the target seam with the maintainer.
- **Evidence level:** E1 (static inspection plus existing test fixture behavior), not cryptographic E5/E7 proof.

## Required resolution

A maintainer must approve the release public-key fingerprint and authoritative trust source. Only then should implementation add cryptographic verification and deterministic tests for valid, tampered, wrong-key, missing-signature, and digest-mismatch cases. Existing signed v2.0.0 artifacts must remain byte-for-byte immutable. Until both signature verification and trusted-key comparison pass, `release_signature` must remain OPEN.

## Invariant, rollback, and remaining risk

**Invariant:** no release can be called signature-verified solely because a record contains non-empty strings and a matching digest. **Rollback:** this record can be reverted without touching code or signed artifacts. **Remaining risk:** the release gate may currently produce a false signature PASS; issue #33 blocks release verification work pending the owner-approved key trust root and test seam.
