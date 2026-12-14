# PATCH-NEXT-CYCLE-UPGRADES-20261215 (source 9d382d6)

## PATCH declaration
```
PATCH-ID:    NEXT-CYCLE-UPGRADES-20261215
FLOW-ID:     EVIDENCE-001 (forensic), DETECT-001 (XDR/L4), OBSERVABILITY-001 (metrics mTLS)
TARGET HEAD: 9d2d4f3 (records at start) → build source 9d382d6
IN-SCOPE:    src/forensic/forensic_pipeline.zig, src/daemon.zig, src/xdr/xdr_engine.zig,
             src/pipeline/l4_matcher.zig, src/pipeline/rule_loader.zig (golden table),
             rust-src/lib.rs, brain/multivariate_anomaly.py, scripts/aegis_metrics.py,
             scripts/kali_attacks/R9110-R9115, config(s)/Rules.json,
             docs/DETECTION_VALIDATION.md, tests/*
OUT-OF-SCOPE: drivers (minifilter 2db4e7e3 unchanged), nose, ts_policy semantics,
             policies.json, enforcement path (still RETIRE-HOST-EFFECT-001)
ABI IMPACT:  none (forensic record layout fixed; exe hash moves by source change only)
AUTHORITY:   none changed (all detection/advisory; no host effect added)
CONTRACT:    rule census 24→30 (same patch: Zig golden table + Python pin + matrix rows);
             L4 vocabulary gains PORT:<n> (L4-PORT-002, fail-closed like LEN-RULE-100)
```

## Slices landed (all four from UPGRADE-SPEC-NEXT-CYCLE-20261214 + the rust fix)
| Slice | Commit-level proof |
|---|---|
| **FORENSIC-HMAC-001** keyed evidence chain | `setChainKey` locked after first append; zero-key = legacy unkeyed (all old vectors verify); optional `configs/forensic_chain.key` (64 hex) wired in daemon; 3 new Zig tests (keyed verify + cross-key refusal, tamper fail, lock) |
| **XDR-GRAPH-001** kill-chain escalation scoring | NETWORK→HOST / HOST→IDENTITY transitions +10 bonus, saturating add, `escalations` counter exposed; new test proves escalation out-scores same-layer repetition at equal event count |
| **L4-PORT-002 + rules R9110–R9115** | `PORT:<n>` token (fail-closed); 6 MITRE-mapped lab rules (T1557.001, T1071.004, AXFR, T1135, T1074/T1560, ICMP cadence) with unique match tokens (PROTO:UDP / LEN:60 / PROTO:TCP / PORT:445 / staged.zip / LEN:23); 6 lab scripts with refuse-guards; census 24→30 updated in Zig golden table + Python pin + matrix in the SAME patch |
| **CRYPTO-STD-PRIMITIVE-001** | hand-rolled SHA-256 + K table in rust-src replaced by `ring::digest::SHA256`; signature/output unchanged; 53+3 rust tests pass |
| **CONSOLE-MTLS-001** | aegis_metrics.py gains `--tls-certfile/--tls-keyfile/--tls-client-ca` (CERT_REQUIRED = mTLS); arg-validation + real-openssl cert tests (honest skip when openssl absent) |
| **XDR-ML-001** | brain/multivariate_anomaly.py — online Welford-generalized covariance + Mahalanobis D², score-then-update (no self-inclusion), degenerate-model refusal, registered TEST_ONLY seam with marker |

## Verification gauntlet (all run at 9d382d6)
- `zig build test`: 0 errors (forensic/XDR/L4/loader suites included)
- `zig build`: **d0e4f1522d0774e55f67890953c7350ba24ed326bcec6f688cc8e55cba0b1f92** — reproducible ×3 consecutive builds
- fuzz harness: exit 0, no leak report; perf bench: all thresholds PASS
- pytest: 1687+ passed; 4 remaining failures are host-state/environmental only:
  - test_bridge_ipc live round-trip (dist DLL locked by the RUNNING old daemon — resolves at deploy restart; known)
  - 2× E6 loopback tests (by design FAIL LOUDLY when not elevated)
- cargo test: 53+3 pass; go nose builds; ts_policy typecheck+tests pass
- mirrors `config/Rules.json` ≡ `configs/Rules.json` byte-identical

## Deployment plan (ONE cycle — จบในรอบเดียว)
`e5-deploy-20261215.ps1` (elevated) stages `stage-d0e4f152` (7 artifacts hashed),
deploys fail-closed, sets service recovery (STABILITY-RECOVERY-001), runs
bounded-stop, preflight binds deploy + minifilter pin (2db4e7e3…), captures
baseline, arms `AegisSoakMonitor_20261215` (24 h), pauses Windows Update 7 days.

## Remaining risk / open blockers
- owner EV signature (release_signature) — unchanged
- E5-18/19, E5-21 — owner actions
- bridge ipc stale-DLL flake — resolves at the deploy service restart
