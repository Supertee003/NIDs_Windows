# USER_GUIDE.md — Phase 7 deliverable

**Head:** `9c7ff59` · Operator workflow from zero to evidence review

## 1. Start / status
```
python tools/aegisctl.py start | status | health
```
health must show: runtime_state RUNNING · degraded false · 7/7 subsystems ·
integrity continuous · queue drops 0.

## 2. Watch detections
```
python tools/aegisctl.py alerts            # alert stream
python tools/aegisctl.py incidents list    # XDR incidents (advisory)
python tools/aegisctl.py xdr list --json   # machine form
```
Both dashboards render the same surfaces:
- GUI: `aegis_dashboard` (egui) — DEFCON, components, forensics, rules, XDR incidents, queue health
- HTML: `docs/dashboard/soc_dashboard.html` (open in a browser; regenerate data with `python tools/soc_dashboard_export.py`)

## 3. Investigate an incident
```
python tools/incident_timeline.py          # joined evidence timeline (zero writes)
python tools/aegisctl.py forensics         # chain integrity for the window
python tools/aegisctl.py xdr verify        # replay-verify persisted XDR
```
Timeline rows cite their source file; incident/trace/rule grouping follows the
correlation IDs inside the records.

## 4. Tune and give feedback
```
python tools/aegisctl.py mark-fp ...       # report a false positive
python tools/aegisctl.py fp                # review FP feedback
```
Rules are edited in configs/Rules.json only (one canonical file), then reloaded
via scripts/reload_rules_control.ps1.

## 5. Enrich with threat intel (optional)
Copy docs/examples/ioc_feeds.example.json → configs/ioc_feeds.json, fill your
feeds (native list or STIX 2.1 bundle — the same shape taxii_push.py exports),
restart the brain. Enrichment is advisory: hits attach provenance to evidence,
never change verdicts.

## 6. Verify evidence any time
```
python tools/aegisctl.py forensics && python tools/aegisctl.py xdr verify
python scripts/check_summary.py && python tools/truth.py verify
```

## Golden rules
- Everything is detection-only: AEGIS never takes a host action; findings are evidence
- All counters are honest: if something dropped, it is counted and shown
- Don't trust narrative — replay: xdr verify + forensics + pytest
