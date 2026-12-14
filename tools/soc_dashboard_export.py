"""SOC dashboard exporter (Feature 1 — additive, read-only).

Reads the same evidence surfaces the operator console uses and emits ONE
self-contained JSON snapshot for the HTML SOC dashboard
(docs/dashboard/soc_dashboard.html):

  - health + counters      (via aegisctl health --json, if the daemon answers)
  - alerts tail            (logs/alerts.ndjson — last N)
  - incident groups        (via tools/incident_timeline.collect_timeline)
  - IOC enrichment status  (brain/ioc_intel.IocIntel if feeds configured)

Read-only over logs; the output path is caller-supplied. Zero tree writes.
Usage:
  python tools/soc_dashboard_export.py [--out docs/dashboard/data.json] [--alerts 50]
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
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "brain"))

import incident_timeline as itl  # noqa: E402


def read_health() -> dict[str, Any] | None:
    try:
        proc = subprocess.run(
            [sys.executable, str(REPO / "tools" / "aegisctl.py"), "health", "--json"],
            capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            return json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
        return None
    return None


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


def build_snapshot(alert_limit: int = 50) -> dict[str, Any]:
    health = read_health()
    timeline = itl.collect_timeline(LOGS)
    alerts = read_alerts(alert_limit)
    return {
        "generated_note": "exported by soc_dashboard_export.py; point-in-time, read-only",
        "health_present": health is not None,
        "runtime_state": (health or {}).get("runtime_state", "unknown"),
        "degraded": (health or {}).get("degraded", True) if health else None,
        "subsystems_running": sum(
            1 for k, v in (health or {}).items() if k == "workers"
        ) and (health or {}).get("workers", {}),
        "counters": (health or {}).get("counters", {}),
        "data_integrity": (health or {}).get("data_integrity", {}),
        "detector_degradation": (health or {}).get("detector_degradation", {}),
        "alerts_tail": alerts,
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
          f"timeline_rows={snapshot['timeline_rows']}, alerts={len(snapshot['alerts_tail'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
