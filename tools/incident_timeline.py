"""Incident timeline builder (Feature 3 — read-only investigation tool).

Joins every local evidence surface that shares an event_id into ONE ordered
timeline per incident:
  - logs/aegis_core.ndjson   (canonical event projection)
  - logs/alerts.ndjson       (file-only local alerts)
  - forensic receipt rows    (via aegisctl incidents/events when available)

Read-only over logs (test-hygiene rule 2: this tool never writes tracked
tree state; output goes to stdout or a caller-supplied path outside the
tree). Joins are evidence-preserving: every row keeps its original source
file so an investigator can cite where each line came from.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

LOGS = Path(__file__).resolve().parents[1] / "logs"


def _read_ndjson(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                rows.append({"_unparseable": line[:200], "_source": path.name})
    return rows


def collect_timeline(logs_dir: Path | None = None) -> list[dict[str, Any]]:
    """One merged, timestamp-ordered evidence timeline (all rows tagged)."""
    logs = logs_dir or LOGS
    merged: list[dict[str, Any]] = []
    for surface in ("aegis_core.ndjson", "alerts.ndjson"):
        for row in _read_ndjson(logs / surface):
            row["_source"] = surface
            merged.append(row)
    def _ts(r: dict[str, Any]):
        for key in ("timestamp_ms", "ts_ms", "timestamp", "last_event_ms"):
            v = r.get(key)
            if isinstance(v, (int, float)):
                return (float(v),)
        return (0.0,)
    merged.sort(key=_ts)
    return merged


def group_by_incident(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group rows by incident/rule/trace identity (event_id falls back)."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        key = None
        for k in ("incident_id", "trace_id", "rule_id", "event_id"):
            if r.get(k) not in (None, 0, ""):
                key = f"{k}={r[k]}"
                break
        key = key or "unattributed"
        groups.setdefault(key, []).append(r)
    return groups


def render(rows: list[dict[str, Any]]) -> str:
    """Plain-text incident timeline for the console/pager."""
    lines: list[str] = []
    for key, group in sorted(group_by_incident(rows).items()):
        lines.append(f"== {key} ({len(group)} rows)")
        for r in group:
            ts = next((r.get(k) for k in
                       ("timestamp_ms", "ts_ms", "timestamp") if k in r), "-")
            what = r.get("event_type") or r.get("kind") or r.get("message") or "?"
            rule = r.get("rule_id", "")
            ev = r.get("event_id", "")
            lines.append(f"  ts={ts} ev={ev} rule={rule} {what} [{r['_source']}]")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    logs_dir = Path(args[0]) if args else LOGS
    rows = collect_timeline(logs_dir)
    print(render(rows) if rows else "(no evidence rows found)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
