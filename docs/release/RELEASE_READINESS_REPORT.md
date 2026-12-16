# RELEASE_READINESS_REPORT.md — Phase 7 deliverable (Lead 7.3)

**Head:** `9c7ff59` · **Date:** 2026-12-15 · Release state machine per plan §7.3

## Release status: **VERIFIED → Release Candidate pending owner gates**

| Plan state | Meaning | Where AEGIS stands |
|---|---|---|
| Development | in development | passed |
| Experimental | testable with limits | passed (2026-11-22: v1.1 signed RC) |
| Verified | passed defined test criteria | **PASSED** — 1,729 tests, E2-STRESS, reproducible build, truth gates, 24h soak PASS (prior bundle) |
| Release Candidate | ready for pre-release testing | **CURRENT** — bundle 02f1f19c staged; needs one fresh elevated E5 deploy + 24h window on the current tree |
| Shippable | passed release gate with evidence | v6.0.0 published and owner-signed 2026-12-16; remaining for the NEXT gate round: (a) official fail-closed soak closure via the fresh window (armed 2026-12-17, unique ID/dir/latch), (b) owner trust-anchor registration (owner-only), (c) E5-18/19 elevated execution, (d) E5-21 browser proof |

## Gate table (what would flip Shippable)
| Gate | Owner | Evidence artifact |
|---|---|---|
| soak_24h on current bundle | run e5-deploy-20261215.ps1 (elevated) | EVI-SOAK-PASS for e5-soak-20261215 |
| release_signature (EV) | owner production EV signing | release/release-status.json re-eval |
| clean_host_e5 preflight | elevated preflight recording 02f1f19c | preflight-postboot refresh |
| E5-18 rollback re-execution | e5-uninstall-rollback.ps1 | e5-18-19-results.txt |
| E5-19 uninstall/cleanup | same script | same |
| E5-21 browser proof | owner browser session | EVI-E5-21 |

## Hard rules honored
- No state moves to Shippable because "build passes" (plan §7.3) — the gates above are the acceptance criteria
- The signature over bundle bc213cc was superseded by the owner signature over the 02f1f19c bundle (digest D339D772, verified exit 0); trust-anchor doc registration is owner-only and pending
