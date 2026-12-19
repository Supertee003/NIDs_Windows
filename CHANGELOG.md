# Changelog

All notable changes to AEGIS NIDS Windows are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/).

## [6.0.0] — 2026-12-16 — SHIPPABLE (owner-signed)

The first release carrying the full current tree: every qualification gate
PASS at build source 9c7ff59, soak window e5-soak-20261215 CLOSED PASS
(24.33/24.0 h, zero problems, zero drops), and the deployed bundle
(runtime 02F1F19C) owner-signed with ed25519 over its SHA256SUMS
(digest D339D772...), verified by tools/sign_release.py.

### Highlights
- 30 detection rules; L7 live-wire fire PROVEN at E5 (R9059 XSS fired on real
  outbound HTTP, forensic chain verified, detection-only invariant held).
- Keyed forensic evidence chain (FORENSIC-HMAC-001): attacker-grade tamper
  now requires the chain key, not just re-hashing.
- Advisory enrichment seam: IOC provenance + per-host behavioral deviation +
  multivariate Mahalanobis anomaly scores attached to evidence (verdicts
  untouched).
- SOC dashboard v2: 14 KPI cards, live XDR incident correlation, per-source
  queue health (event-loss visibility).
- Incident timeline tool; rules 24 -> 30 (MITRE ATT&CK R9110-R9115).
- Deployment config parity (CONFIG-PARITY-001): deploy_runtime_bundle.ps1
  now refuses to ship without the canonical 30-rule config.
- Testing: 2,203 Zig tests + 1,729 pytest + fuzz CI smoke + mutation testing
  3/3 caught (incl. new linkage-only tamper test MUT-TEST-001).
- 486 evidence entries, 0 open issues, CI green, docs baseline complete
  (32 deliverable documents).

## [Unreleased]

### Fixed — 2026-12-19 (source `73dfa91`)
- **Minifilter resume-storm data loss (RING-DYNAMIC-001):** replaced the fixed 16 MiB ring with a lock-protected chain of 1024-record chunks grown on demand: 16 MiB retained steady-state budget, 64 MiB hard ceiling (139 chunks / 142,336 records, ~3.4x the measured 41,505-record burst), spare chunks trimmed as backlog drains, cap/pool exhaustion still increments `DroppedEvents`; record layout and `READ_EVENTS`/`GET_STATS` unchanged. Host E2 harness compiles the real storage functions and passes 5 cases (45,000-record storm zero drops, 143,000-write hard cap with counted drops, interleaved recycle, allocation failure, basic FIFO/stats). Still E2 only: no WDK rebuild, driver load, deploy or soak PASS is claimed; no suspend/power callback and the ring remains capacity-capped.
- **Worktree-independent component audit (`c9632e5`):** `Windows-Verified` no longer becomes true because an ignored local `build/x64/*.sys` file exists; it now requires a recorded PASS clean-host preflight bound to a deploy artifact from the current runtime source (fail-closed; tests added). Current board stays 2/6 PASS, 4/6 OPEN.
- **Live soak evidence:** window `e5-soak-20261217-postboot` remains FAILED/latched; latest recorded `check-20261219-141902.json` is FAIL at 47.33/24.0 h (daemon DEGRADED, services RUNNING, `minifilter_ring_dropped` 5961 > loss budget 0, all other loss/shed counters 0). No threshold, budget, verdict or latch rule was relaxed.

### Fixed — 2026-12-19 (source `4bbac96`)
- **External review remediation:** W1-01 dashboard rule mutation now reports partial
  success with HTTP 409 when reload fails; W3-02/03/04 Mouth JSON parser strictness
  and top-level precedence; W3-05/06/07 aegisctl snapshot exit codes, `CHECK_ERROR`
  authority state, and `components_error`; W3-01 rejected as unreachable.
- **Fail-closed soak gate:** `tools/final_audit.py` reads `check-*.json` samples and
  sticky `failure-latch.json` (unreadable/orphan latch fails closed); live window
  `e5-soak-20261217-postboot` correctly reports FAILED/latched (daemon DEGRADED,
  `minifilter_ring_dropped` 5961 above loss budget 0). Release status reconciled to
  NOT SHIPPABLE (2/6 PASS, 4/6 OPEN).

### Added — current-head cycle (December 2026)
- **Advisory enrichment seam** (`brain/advisory_enrichment.py`): IOC
  provenance + per-host behavioral deviation attached to anomaly-log
  evidence. Verdicts untouched (detection-only invariant); exception-safe;
  warmup fail-closed. Optional `configs/ioc_feeds.json` (example in
  `docs/examples/`).
- **Per-host behavioral profiles** (`brain/host_behavior_profile.py`):
  EMA baselines over 5 connection features, deviation score ≥ 3× baseline.
- **IOC threat-intel store** (`brain/ioc_intel.py`): multi-feed, IP
  exact/CIDR + domain suffix + hash, provenance preserved on every hit.
- **Multivariate anomaly detection** (`brain/multivariate_anomaly.py`):
  per-source Mahalanobis D² score-then-update (self-inclusion error fixed).
- **SOC dashboard v2** (`docs/dashboard/soc_dashboard.html` + read-only
  exporter): 14 KPI cards, live XDR incident correlation, per-source queue
  health (event-loss visibility), host correlation, joined evidence
  groups; data twins `data.js`/`data.json`.
- **Incident timeline tool** (`tools/incident_timeline.py`): joins
  `aegis_core.ndjson` + `alerts.ndjson` into one timestamp-ordered,
  source-cited timeline; zero tree writes.
- **Detection rules 24 → 30**: L4-PORT-002 fail-closed port tokens,
  MITRE ATT&CK rows R9110–R9115, lab scripts with REFUSE guards.
- **Keyed forensic evidence chain** (FORENSIC-HMAC-001): optional
  `configs/forensic_chain.key`, locked-after-first-append, zero-key =
  legacy compatibility mode.
- **Kill-chain XDR escalation** (XDR-GRAPH-001): escalation bonus +
  escalations counter on advisory incidents.
- **Metrics TLS**: `aegis_metrics.py --tls-certfile/--tls-keyfile/
  --tls-client-ca` (client-cert required when CA is set).
- **Crypto primitive standardization**: Rust SHA-256 hand-rolled table →
  `ring::digest`.
- **E2 sustained-overload queue test** (E2-STRESS-001): 2× capacity flood
  through the real pipeline — sheds are real, counted, and recovery is
  proven (accepted == drained).
- **E5 lifecycle scripts**: deploy + uninstall/rollback qualification for
  the owner (`admin-evidence/e5-soak-20261214/`).
- **Security hardening**: analyze-error evasion counter (fail-open is
  observable), metrics HTTP hardening (timeout, server fingerprint
  removal, nosniff), dependency audit clean (pip-audit, cargo, npm).

### Verified
- 24-hour soak window `e5-soak-20261212`: **PASS** at 24.03/24.0 h, zero
  problems (bundle `44d8c01`). Current-head board 6/6 at the
  repository_worktree_disposition level.
- Release signature gate: PASS via owner-delegated ed25519 over the
  `bc213cc` bundle SHA256SUMS (owner EV signing for the current runtime
  tree is a separate owner decision).

## [2.0.0] — 2026-12-09

### Added
- Vertical-slice architecture: Zig runtime spine (Tier-1), Python
  analytics brain (Tier-2), Rust detection-only PEP (Tier-3), Go packet
  acquisition (Nose), C++/C native telemetry adapters (ETW, FIM,
  Registry, WFP), minifilter driver.
- Canonical event schema with one-wire-N-codecs staging
  (`shared/protocol/wire_v2.md`).
- Hash-chained, CRC-checked forensic record store with replay
  verification.
- Machine-readable truth layer (`SYSTEM_MAP.json`, `FLOW_MAP.json`,
  `AUTHORITY_MAP.json`, `CONTRACT_MAP.json`, `EVIDENCE_INDEX.json`) gated
  by `tools/truth.py`.
- Evidence-graded test matrix E0–E7 with honesty ratchets (scope
  ratchet, seam disposition, component matrix).

### Security
- Detection-only authority model: no component authorizes a host effect
  (RETIRE-HOST-EFFECT-001); enforcement language in older documents is
  historical.

## [1.1] — 2026-11-22

### Added
- First signed release candidate (`466a226`, build source `a53eda8`):
  signed bundle, setup installer trial, SHA256SUMS + signatures.

[Unreleased]: https://github.com/Supertee003/NIDs_Windows/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/Supertee003/NIDs_Windows/compare/v1.1...v2.0.0
[1.1]: https://github.com/Supertee003/NIDs_Windows/releases/tag/v1.1
