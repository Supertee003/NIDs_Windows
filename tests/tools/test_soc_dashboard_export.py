"""Tests for tools/soc_dashboard_export.py (Feature 1 — additive exporter)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EXPORT = REPO / "tools" / "soc_dashboard_export.py"


def test_export_writes_js_and_json_twins(tmp_path: Path) -> None:
    out = tmp_path / "data.js"
    r = subprocess.run([sys.executable, str(EXPORT), "--out", str(out), "--alerts", "5"],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-500:]
    js = out.read_text(encoding="utf-8")
    assert js.startswith("window.AEGIS_DATA = ") and js.rstrip().endswith(";")
    twin = json.loads((tmp_path / "data.json").read_text(encoding="utf-8"))
    assert twin["generated_note"].startswith("exported by soc_dashboard_export.py")
    assert "runtime_state" in twin and "data_integrity" in twin
    assert "incident_groups" in twin and "alerts_tail" in twin
    # v2 surfaces: XDR incidents, queue per-source, metrics (flows/detections)
    assert "xdr" in twin and "incidents" in twin["xdr"]
    assert "queue" in twin and "by_source" in twin["queue"]
    assert "metrics" in twin


def test_ioc_hits_from_anomaly_log(tmp_path: Path, monkeypatch) -> None:
    # enrichment hits surface with provenance; malformed lines skipped
    import importlib.util
    spec = importlib.util.spec_from_file_location("sde", EXPORT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fake_log = tmp_path / "anomalous.json"
    fake_log.write_text(
        json.dumps({"attack_type": "Port Scan", "src_ip": "203.0.113.9",
                    "advisory_enrichment": {"ioc": [
                        {"kind": "ip", "value": "203.0.113.9",
                         "source": "feed-a", "confidence": 0.9,
                         "first_seen": "2026-12-15"}],
                        "behavior_deviation": 4.2}}) + "\n"
        + "{broken json\n",
        encoding="utf-8")
    monkeypatch.setattr(mod, "LOGS", tmp_path)
    hits = mod.read_ioc_hits()
    assert len(hits) == 1
    assert hits[0]["attack"] == "Port Scan"
    assert hits[0]["ioc"][0]["source"] == "feed-a"
    assert hits[0]["behavior_deviation"] == 4.2


def test_export_snapshot_shapes(tmp_path: Path) -> None:
    # offline shapes: every XDR incident carries entity+evidence+confidence,
    # every queue source carries pushed+dropped (loss visibility contract)
    import importlib.util
    spec = importlib.util.spec_from_file_location("sde", EXPORT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    snap = mod.build_snapshot(alert_limit=3)
    for inc in snap["xdr"]["incidents"]:
        assert "entity" in inc and "evidence" in inc and "confidence" in inc
    for src in snap["queue"]["by_source"]:
        assert "pushed" in src and "dropped" in src


def test_export_is_read_only_over_logs(tmp_path: Path) -> None:
    out = tmp_path / "data.js"
    before = None
    logs = REPO / "logs"
    if logs.exists():
        before = sorted((p.name, p.stat().st_mtime) for p in logs.iterdir())
    subprocess.run([sys.executable, str(EXPORT), "--out", str(out), "--alerts", "5"],
                   capture_output=True, text=True, timeout=120, check=True)
    if before is not None:
        after = sorted((p.name, p.stat().st_mtime) for p in logs.iterdir())
        assert before == after  # zero mutations of tracked evidence state
    assert out.exists()
