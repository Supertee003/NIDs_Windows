# CONFIGURATION_GUIDE.md — Phase 7 deliverable

**Head:** `9c7ff59` · Canonical config surface at current HEAD

## Core configuration
| Item | Path | Notes |
|---|---|---|
| Detection rules (single canonical) | `configs/Rules.json` | 30 rules; FNV-1a hashes; mirrors must be byte-identical (contract AC4); reload via `scripts/reload_rules_control.ps1` |
| Forensic chain key (optional) | `configs/forensic_chain.key` | enables keyed HMAC chain; locked after first append; gitignored; absent = legacy mode (flagged) |
| IOC feeds (optional) | `configs/ioc_feeds.json` | native feeds shape OR raw STIX 2.1 bundle; example: docs/examples/ioc_feeds.example.json; absent = empty intel |
| Metrics TLS (optional) | `--tls-certfile --tls-keyfile --tls-client-ca` | client-cert REQUIRED when CA configured (CONSOLE-MTLS-001) |
| Anomaly log cap | `ANOMALY_LOG_*` constants (brain) | hard ceiling + bounded rotation backups |

## Environment variables
See docs/ENV_VARS.md (canonical list). Secrets never enter configs or CLI args —
the taxii/consul-style surfaces read credentials from the environment only.

## Reload semantics
- Rules: controlled reload through the control pipe (report-gated; tests pin reload reports)
- IOC feeds: read at brain startup; changing the file requires brain restart (by design — no partial-state feeds)
- TLS/metrics: restart of the metrics surface

## Validation
`python tools/truth.py verify` + `python scripts/check_summary.py` remain green
after ANY config change; CI fails otherwise. Malformed configs degrade to
declared-safe modes with counters (never crash, never fail open).
