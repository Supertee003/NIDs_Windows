# AEGIS v1.1 — canonical scope lock

**STATUS:** canonical scope for the product name, README, runtime, capability
manifest, operations guide, demo and release notes. This page is a **scope
decision record, not new evidence**. It changes no gate, verdict, evidence level,
authority, signature or source file.

> Always read the current status from [`release/release-status.json`](../release/release-status.json).
> Do not treat `v1.1`, `6/6`, `5/6` or any gate count as an automatically current
> value: verify the Git tag and the release manifest first. The published release
> identity is immutable; the current build source is a **different** board.

## 1. Product identity

**AEGIS Kernel NIDS**

A Windows-native Network Intrusion Detection System that uses kernel-assisted
telemetry and user-mode processing to collect, analyze and store evidence of
security-relevant events.

- **Operational mode:** Detection-only / Observe-only.
- **Host enforcement:** disabled (`prevention_gate=closed`, `host_effect_capable=false`).
- **Policy evaluation:** Rust PEP produces detection evidence; it has no host-effect authority.

## 2. Release scope

In scope for `v1.1`:

- Development.
- Qualification.
- Observe-only evaluation.

Explicitly **out of scope** for this release:

- Production fleet deployment before qualification.
- Automatic network blocking.
- Process termination.
- Host isolation.
- Any claim that the product is an IPS.

This release does **not** provide an authorized production prevention or IPS
capability. Historical lab enforcement material is retained as historical or
lab evidence only; it does not describe production behavior.

## 3. Status vocabulary (anti-ambiguity)

| Term | Meaning | Current value |
|---|---|---|
| Published release identity | Immutable `v1.1` / signed candidate `466a226` / build source `a53eda8` | SHIPPABLE, 6/6 gates PASS, `open=0` — **HISTORICAL relative to current source** |
| Current repository build source | `73dfa9104204a0ddcdb744f5ef8feb1473eb1148` | **NOT SHIPPABLE** — current-head board 2/6 PASS (truth_artifacts, evidence_debt), 4/6 OPEN: `component_audit` (Part II Windows-Verified 4/5: requires a recorded current-source host preflight/deploy; ignored build/x64/*.sys files are not evidence), `release_signature` (signed 02f1f19c tree from `9c7ff59` predates this source), `clean_host_e5` (no deploy/preflight from this source), `soak_24h` **FAILED** (live window `e5-soak-20261217-postboot` latched at 2026-12-18T14:59:05+07:00; latest recorded check-20261219-141902.json FAIL 47.33/24.0 h, daemon DEGRADED, minifilter_ring_dropped 5961 > budget 0); RING-DYNAMIC-001 dynamic chunked ring fix implemented at E2 only (no host deploy/soak PASS claimed); E5-18 rollback re-execution, E5-19 uninstall/cleanup, E5-21 browser proof (issue #65) NOT_PROVEN |
| Active deployed soak candidate | `9c7ff598419f23833fe1a90774cd0420562a0465` | deployed bundle exe `02F1F19C…` from source `9c7ff59`; window `e5-soak-20261217-postboot` FAILED and latched (the `bc213cc`-era voided window history is in git log) |
| Product scope | Detection-only / Observe-only | unchanged by either board |

`open=0` on the published release means zero gates remain open; it does **not**
mean zero gates passed. Never quote one board's numbers under the other board's
label.

## 4. Surfaces bound by this scope

Every surface below must use this page as the scope source and
`release/release-status.json` as the status source:

- `README.md`
- Runtime / capability manifest (`AUTHORITY_MAP.json`, `RUNTIME_CONTRACT.md`)
- Operations guide (`docs/operations/QUICK_START.md`)
- Demo (`docs/portfolio/DEMO.md`)
- Release notes / release board (`release/release-status.json`, `docs/gates/PRODUCTION_READINESS.md`)
- Verification summary (`docs/portfolio/VERIFICATION_SUMMARY.md`)

A feature or document that conflicts with §1–§2 is out of scope until an owner
decision amends **this** page first.

## 5. Boundary to source work

Adding a feature, relaxing a gate, or enabling a host effect is a separate
`SOURCE_PATHS` patch transaction under `AGENTS.md`; it is not a documentation
edit and is not authorized by this scope lock. Source-level claims must still
carry their own build, test and host evidence.
