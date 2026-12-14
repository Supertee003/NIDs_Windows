"""Tests for tools/incident_timeline.py (Feature 3 — investigation join)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".." / "tools"))
import incident_timeline as it  # noqa: E402


def _write_ndjson(path: Path, rows: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")


def test_collect_joins_both_surfaces_ordered(tmp_path: Path) -> None:
    _write_ndjson(tmp_path / "aegis_core.ndjson", [
        {"timestamp_ms": 200, "event_id": 2, "event_type": "forward"},
        {"timestamp_ms": 100, "event_id": 1, "event_type": "forward"},
    ])
    _write_ndjson(tmp_path / "alerts.ndjson", [
        {"timestamp_ms": 150, "event_id": 1, "rule_id": 9059, "kind": "alert"},
    ])
    rows = it.collect_timeline(tmp_path)
    assert len(rows) == 3
    assert [r["timestamp_ms"] for r in rows] == [100, 150, 200]
    assert {r["_source"] for r in rows} == {"aegis_core.ndjson", "alerts.ndjson"}


def test_collect_survives_corrupt_lines(tmp_path: Path) -> None:
    (tmp_path / "aegis_core.ndjson").write_text(
        '{"ok":1,"timestamp_ms":5}\nCORRUPT LINE{{{\n', encoding="utf-8")
    rows = it.collect_timeline(tmp_path)
    assert len(rows) == 2
    corrupt = [r for r in rows if "_unparseable" in r]
    assert len(corrupt) == 1 and corrupt[0]["_unparseable"].startswith("CORRUPT")


def test_group_prefers_incident_then_trace_then_rule() -> None:
    rows = [
        {"incident_id": 7, "trace_id": 9, "event_id": 1},
        {"trace_id": 9, "event_id": 2},
        {"rule_id": 55, "event_id": 3},
        {"event_id": 4},
        {"no_ids": True},
    ]
    groups = it.group_by_incident(rows)
    assert set(groups) == {"incident_id=7", "trace_id=9", "rule_id=55",
                           "event_id=4", "unattributed"}


def test_render_cites_source_file_per_row(tmp_path: Path) -> None:
    _write_ndjson(tmp_path / "alerts.ndjson", [
        {"timestamp_ms": 1, "event_id": 9, "rule_id": 30, "kind": "alert"}])
    out = it.render(it.collect_timeline(tmp_path))
    assert "alerts.ndjson" in out and "rule=30" in out


def test_main_read_only(tmp_path: Path, capsys) -> None:
    _write_ndjson(tmp_path / "aegis_core.ndjson", [
        {"timestamp_ms": 1, "event_id": 5}])
    before = sorted(p.name for p in tmp_path.iterdir())
    rc = it.main([str(tmp_path)])
    assert rc == 0
    assert "event_id=5" in capsys.readouterr().out
    after = sorted(p.name for p in tmp_path.iterdir())
    assert before == after  # zero writes
