"""SOC dashboard exporter (Feature 1 — additive, read-only).

Gathers EVERY live surface the control plane exposes and emits ONE snapshot
for the HTML SOC dashboard (docs/dashboard/soc_dashboard.html):

  - health + counters         (aegisctl health --json)
  - metrics snapshot          (aegisctl metrics — detections/anomalies/flows)
  - XDR incidents             (aegisctl xdr list --json — live correlation)
  - queue per-source health   (aegisctl queue --json — pushed/dropped/active)
  - alerts tail               (logs/alerts.ndjson — last N)
  - joined evidence timeline  (tools/incident_timeline.collect_timeline)

Read-only over logs and the control pipe; the output path is caller-supplied.
Usage:
  python tools/soc_dashboard_export.py [--out docs/dashboard/data.js] [--alerts 50]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
LOGS = REPO / "logs"
CTL = str(REPO / "tools" / "aegisctl.py")
sys.path.insert(0, str(REPO / "tools"))

import incident_timeline as itl  # noqa: E402


def _ctl_json(*argv: str) -> dict[str, Any] | None:
    try:
        proc = subprocess.run([sys.executable, CTL, *argv, "--json"],
                              capture_output=True, text=True, timeout=30)
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
        return None
    return None


def read_health() -> dict[str, Any] | None:
    return _ctl_json("health")


def read_metrics() -> dict[str, Any] | None:
    # `metrics` has no --json flag; its output is already JSON
    try:
        proc = subprocess.run([sys.executable, CTL, "metrics"],
                              capture_output=True, text=True, timeout=30)
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
        return None
    return None


def read_xdr() -> dict[str, Any] | None:
    return _ctl_json("xdr", "list")


def read_queue() -> dict[str, Any] | None:
    return _ctl_json("queue")


def read_alerts(limit: int = 50) -> list[dict[str, Any]]:
    path = LOGS / "alerts.ndjson"
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return rows[-limit:]


def read_ioc_hits(limit: int = 20) -> list[dict[str, Any]]:
    """Advisory-enrichment hits from the brain's anomaly log tail.
    Entries whose advisory_enrichment carries IOC provenance surface here
    so the intel loop is visible end-to-end (detection -> enrichment)."""
    path = LOGS / "anomalous.json"
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            en = r.get("advisory_enrichment") or {}
            if en.get("ioc"):
                rows.append({"ioc": en["ioc"],
                             "behavior_deviation": en.get("behavior_deviation"),
                             "attack": r.get("attack_type") or r.get("threat") or "",
                             "src_ip": r.get("src_ip") or r.get("source_ip") or ""})
    return rows[-limit:]


def build_snapshot(alert_limit: int = 50) -> dict[str, Any]:
    health = read_health()
    metrics = read_metrics() or {}
    xdr = read_xdr() or {}
    queue = read_queue() or {}
    timeline = itl.collect_timeline(LOGS)
    alerts = read_alerts(alert_limit)

    # host correlation: XDR incidents already name entities + evidence counts;
    # rank them so the dashboard shows WHO is most correlated.
    entities = sorted(
        (i for i in xdr.get("incidents", [])),
        key=lambda i: (i.get("evidence", 0), i.get("confidence", 0)),
        reverse=True)

    return {
        "generated_note": "exported by soc_dashboard_export.py; point-in-time, read-only",
        "health_present": health is not None,
        "runtime_state": (health or {}).get("runtime_state", "unknown"),
        "degraded": (health or {}).get("degraded") if health else None,
        "workers": (health or {}).get("workers", {}),
        "counters": (health or {}).get("counters", {}),
        "metrics": {k: metrics.get(k) for k in (
            "packets_captured", "events_processed", "flows_active",
            "detections", "anomalies", "incidents_open", "forensic_records",
            "blocks", "confirmed_blocks", "errors") if k in metrics},
        "data_integrity": (health or {}).get("data_integrity", {}),
        "detector_degradation": (health or {}).get("detector_degradation", {}),
        "xdr": {
            "scope": xdr.get("xdr_scope", "advisory_read_only"),
            "advisories_total": xdr.get("advisories_total", 0),
            "evidence_total": xdr.get("evidence_total", 0),
            "receipts_recorded": xdr.get("receipts_recorded", 0),
            "incidents": entities[:20],
        },
        "queue": {
            "depth": queue.get("depth"),
            "depth_peak": queue.get("depth_peak"),
            "by_source": queue.get("by_source", []),
        },
        "alerts_tail": alerts,
        "ioc_hits": read_ioc_hits(),
        "incident_groups": itl.group_by_incident(timeline),
        "timeline_rows": len(timeline),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(REPO / "docs" / "dashboard" / "data.js"))
    ap.add_argument("--alerts", type=int, default=50)
    args = ap.parse_args(argv)
    snapshot = build_snapshot(args.alerts)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # data.js form: the dashboard opens from file:// (no server, no CORS) and
    # reads window.AEGIS_DATA. data.json is kept as the canonical JSON twin.
    payload = json.dumps(snapshot, ensure_ascii=False)
    out.write_text("window.AEGIS_DATA = " + payload + ";\n", encoding="utf-8")
    Path(str(out).replace(".js", ".json")).write_text(
        json.dumps(snapshot, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"snapshot -> {out} (runtime_state={snapshot['runtime_state']}, "
          f"timeline_rows={snapshot['timeline_rows']}, "
          f"xdr_incidents={len(snapshot['xdr']['incidents'])}, "
          f"alerts={len(snapshot['alerts_tail'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
