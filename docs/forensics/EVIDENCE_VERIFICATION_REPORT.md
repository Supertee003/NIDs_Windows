# EVIDENCE_VERIFICATION_REPORT.md — Phase 3 deliverable

**Head:** `9c7ff59` · **Verified on:** live daemon + full test run 2026-12-15

## Live verification (this machine, bundle 0750b1e running)
- `aegisctl forensics` / snapshot: forensic records 4,785,426 — one per processed event (1:1 with events_processed — no orphans)
- Integrity verdict: chain CONTINUOUS across the live window
- XDR snapshot replay-verify: 128 receipts, 324 evidence rows — replay PASS (`aegisctl xdr verify`)

## Test-run verification
- tests/forensics/: chain construction, replay, pagination, payload filter, source-space, evidence graph (tamper paths) — ALL PASS
- Keyed chain (HMAC): lock-after-first-append + wrong-key refusal — ALL PASS
- EVIDENCE_INDEX integrity gate: test_evidence_index_integrity.py PASS (484 entries, check_summary SUMMARY_VALID)

## Verification command set (reproducible)
```
python -m pytest tests/forensics/ -q
python tools/aegisctl.py forensics          # live chain status
python tools/aegisctl.py xdr verify         # replay persisted XDR snapshots
python scripts/check_summary.py             # evidence-index consistency
python tools/truth.py verify                # artifact truth gate
```
