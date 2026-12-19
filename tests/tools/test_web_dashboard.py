"""F5: web dashboard serves live data and degrades honestly.

Pins the F5-changed behavior of tools/aegisctl/web_dashboard/app.py:
  - _select_evidence_log picks the newest existing candidate (service
    path vs dev-tree path) and falls back to the last candidate.
    Uses tmp_path fixtures only; never touches the repo tree.
  - snapshot() carries the queue.stats key (additive; {} when the
    daemon predates the command) alongside the existing schema.
  - WEB-002: the kernel sensor view is additive and cost-separated --
    the snapshot carries sensor counters derived from queue.stats (never
    the ~4s forensic pages), /api/kernel serves the 60s-cached record
    pages, and both degrade honestly.
  - the Flask app answers /api/snapshot with HTTP 200 even when the
    daemon is unreachable (graceful diagnostic mode), and binds
    localhost only (checked statically: no 0.0.0.0 bind).

The live-data proof (feed path = service log, queue buckets present)
runs against the deployed daemon, not here.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[2] / "tools"


def _load_app():
    # app.py uses explicit relative imports (..api, ..contracts), so it
    # must load as its real dotted name under tools/ on sys.path.
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    import importlib

    module = importlib.import_module("aegisctl.web_dashboard.app")
    sys.modules["web_dashboard_under_test"] = module
    return module


app_module = _load_app()


def _touch(path: Path, mtime: float) -> Path:
    path.write_text("{}\n", encoding="utf-8")
    os.utime(path, (mtime, mtime))
    return path


def test_select_evidence_log_prefers_newest(tmp_path):
    old = _touch(tmp_path / "old.ndjson", 1000.0)
    new = _touch(tmp_path / "new.ndjson", 2000.0)
    assert app_module._select_evidence_log([old, new]) == new
    assert app_module._select_evidence_log([new, old]) == new
    assert app_module._select_evidence_log([tmp_path / "missing.ndjson", new]) == new
    fallback = tmp_path / "fallback.ndjson"
    assert app_module._select_evidence_log([fallback]) == fallback


def test_snapshot_schema_carries_queue_key():
    app_module._reset_snapshot_cache()  # live TTL cache; tests want fresh
    assert "queue" in app_module.snapshot()


def test_api_snapshot_answers_without_daemon():
    app_module._reset_snapshot_cache()  # live TTL cache; tests want fresh
    client = app_module.app.test_client()
    response = client.get("/api/snapshot")
    assert response.status_code == 200
    body = response.get_json()
    assert body["schema"] == "aegis.operator.snapshot.v1"
    assert "queue" in body


def test_threat_posture_supplies_the_banner_fields():
    # OPERATOR-001: the per-threat banner consumes only snapshot data the
    # existing posture helper already produces. Daemon DEFCON wins.
    posture = app_module._threat_posture([], {"defcon_level": 2, "defcon_label": "SEVERE"})
    assert posture["defcon"] == 2
    assert posture["label"] == "SEVERE"
    assert "critical" in posture and "high" in posture
    assert "enforcement claim" in posture["basis"]


def test_render_banner_has_threat_branch_after_failclosed_branches():
    source = (TOOLS_DIR / "aegisctl" / "web_dashboard" / "app.py").read_text(encoding="utf-8")
    assert "OPERATOR-001" in source
    assert "snap.threat.defcon" in source
    assert "no enforcement implied" in source
    # Fail-closed / integrity / no-feed messages must keep precedence: the
    # threat banner is the LAST branch, never a replacement for them.
    positions = [
        source.index(x) for x in (
            "!c.available", "integrity==='failed'", "feed.available===false",
            "snap.threat&&",
        )
    ]
    assert positions == sorted(positions)


def test_no_wildcard_bind():
    source = (TOOLS_DIR / "aegisctl" / "web_dashboard" / "app.py").read_text(encoding="utf-8")
    assert 'host="127.0.0.1"' in source
    assert 'host="0.0.0.0"' not in source


def test_stream_emits_connected_frame_first():
    # SSE smoke: the first frame must be the connect preamble (no
    # snapshot required), so this stays fast and daemon-independent.
    stream = app_module._sse_events(interval_s=3600)
    first = next(stream)
    assert first.startswith(": connected")
    assert "retry:" in first
    stream.close()


def test_snapshot_carries_five_components():
    # EVT-162: every snapshot carries the concept registry (fast path:
    # health-derived + path checks, so no new mocks needed here).
    app_module._reset_snapshot_cache()  # live TTL cache; tests want fresh
    comps = app_module.snapshot()["components"]
    assert [c["id"] for c in comps] == ["core", "brain", "nose", "mouth", "bridge"]
    for comp in comps:
        for key in ("name", "language", "role", "version", "status"):
            assert comp[key], (comp["id"], key)
    assert [c["name"] for c in comps] == [
        "AEGIS Core", "AEGIS Brain", "AEGIS Nose", "AEGIS Mouth", "AEGIS Bridge"]


def test_index_page_has_components_section():
    # The section exists in the served template (JS renders the rows).
    client = app_module.app.test_client()
    html = client.get("/").get_data(as_text=True)
    assert "AEGIS Components" in html
    assert "compBody" in html


# --- WEB-001 (UI-001) integration pins ------------------------------------
# The four bullets the EVI entry WEB-001 listed as its pending integration
# test, pinned here: (1) the Flask app imports with the expected routes;
# (2) /api/status returns JSON carrying subsystem status; (3) / renders the
# dashboard HTML; (4) CLI + TUI + Web delegate to ONE control_api truth
# source (no duplicated business logic, no second wire):

def test_web001_flask_app_exposes_expected_routes():
    routes = {rule.rule for rule in app_module.app.url_map.iter_rules()}
    assert {"/", "/api/status", "/api/snapshot", "/api/incidents", "/health"} <= routes


def test_web001_api_status_returns_json_with_subsystem_status():
    app_module._reset_snapshot_cache()  # live TTL cache; tests want fresh
    client = app_module.app.test_client()
    response = client.get("/api/status")
    assert response.status_code == 200
    assert response.is_json
    body = response.get_json()
    assert body["schema"] == "aegis.operator.snapshot.v1"
    health = body["health"]
    assert isinstance(health, dict) and health.get("state")
    subsystems = health.get("subsystems")
    assert isinstance(subsystems, dict)  # never invented; empty is honest
    for name, sub in subsystems.items():
        assert isinstance(sub, dict) and sub.get("state"), name


def test_web001_index_renders_dashboard_html():
    client = app_module.app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert response.mimetype == "text/html"
    html = response.get_data(as_text=True)
    assert html.lstrip()[:15].lower().startswith("<!doctype html>")
    assert "AEGIS NIDS" in html
    assert "Operator Console" in html
    assert "/api/snapshot" in html  # the page polls the same JSON endpoint


def test_web001_cli_tui_web_share_one_control_api_truth_source():
    import importlib
    import importlib.util

    control_api = importlib.import_module("aegisctl.api.control_api")

    # WEB: identity, not a re-implementation.
    assert app_module.get_health_payload is control_api.get_health_payload
    assert app_module.query_control is control_api.query_control
    assert app_module.load_rules is control_api.load_rules

    # TUI (console.py): the same functions from the same module.
    tui = importlib.import_module("aegisctl.console")
    assert tui.get_all_status is control_api.get_all_status
    assert tui.load_rules is control_api.load_rules

    # CLI (tools/aegisctl.py): same module identity; business logic delegated.
    spec = importlib.util.spec_from_file_location(
        "aegisctl_cli_under_test", TOOLS_DIR / "aegisctl.py")
    cli = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(cli)
    assert cli.CONTROL_API_AVAILABLE is True
    assert cli.get_health_payload is control_api.get_health_payload
    assert cli.query_control is control_api.query_control

    # No UI owns a second wire: the control-pipe name appears only in
    # control_api (single definition point for the pipe endpoint).
    for rel in ("aegisctl.py", "aegisctl/console.py", "aegisctl/web_dashboard/app.py"):
        src = (TOOLS_DIR / rel).read_text(encoding="utf-8")
        assert "aegis_control" not in src, rel


# --- WEB-002 kernel sensor view pins ---------------------------------------
# The view is additive and cost-separated: sensor counters derive from the
# queue.stats doc the snapshot already carries (zero extra control calls);
# record pages ride /api/kernel behind a 60s cache because each
# forensics.list page costs a retained-window scan + hash-chain verify
# (~4s). Nothing here is inferred: failures render as unavailable.

def _queue_doc():
    return {
        "depth": 7, "pushed_total": 100, "dropped_total": 4, "shed_overload": 1,
        "wfp": {"state": "ok", "reads": 10, "rows": 20, "last_bytes": 0},
        "minifilter": {"state": "ok", "reads": 11, "rows": 21, "last_bytes": 0, "dropped": 2},
        "by_source": [
            {"name": "capture_etw", "ordinal": 2, "pushed": 90, "dropped": 3},
            {"name": "capture_wfp", "ordinal": 21, "pushed": 20, "dropped": 1},
            {"name": "capture_fim", "ordinal": 3, "pushed": 30, "dropped": 2},
        ],
    }


def test_web002_kernel_sensors_extracted_from_queue_doc():
    sensors = app_module._kernel_sensors(_queue_doc())
    assert sensors["available"] is True
    assert sensors["wfp"]["rows"] == 20
    assert sensors["minifilter"]["dropped"] == 2
    assert [e["name"] for e in sensors["ingress"]] == ["capture_wfp", "capture_fim"]
    assert sensors["ingress"][0] == {"name": "capture_wfp", "pushed": 20, "dropped": 1}
    assert sensors["depth"] == 7 and sensors["dropped_total"] == 4


def test_web002_kernel_sensors_without_queue_doc_degrade():
    sensors = app_module._kernel_sensors(None)
    assert sensors["available"] is False
    assert sensors["wfp"] is None and sensors["minifilter"] is None
    assert sensors["ingress"] == []


def test_web002_kernel_feed_doc_normalizes_and_degrades():
    ok = app_module._kernel_feed_doc({
        "available": True, "records": [{"record_seq": 5}], "records_matched": 1,
        "records_returned": 1, "ring_records": 100, "oldest_record_seq": 50,
        "truncated": False, "verified": True, "integrity": "ok"})
    assert ok["available"] is True and ok["records"][0]["record_seq"] == 5
    assert ok["verified"] is True and ok["integrity"] == "ok"
    down = app_module._kernel_feed_doc(None)
    assert down["available"] is False and down["records"] == []
    assert down["integrity"] == "unavailable" and down["verified"] is False


def test_web002_kernel_feeds_query_both_sources_once(monkeypatch):
    calls = []

    def fake_read(command, payload=None):
        calls.append((command, dict(payload or {})))
        return {
            "available": True,
            "records": [{"record_seq": 42, "event_id": 7, "rule_id": 0,
                         "source": 1, "source_name": "wfp_sensor",
                         "source_space": "canonical", "payload_len": 42,
                         "verified": True}],
            "records_matched": 1, "records_returned": 1, "truncated": False,
            "next_after": None, "ring_records": 100, "oldest_record_seq": 9,
            "max_bytes": 65536, "integrity": "ok", "verified": True,
        }

    monkeypatch.setattr(app_module, "_read", fake_read)
    app_module._reset_snapshot_cache()
    try:
        doc = app_module._read_kernel_feeds_cached()
        forensic_calls = [c for c in calls if c[0] == "forensics.list"]
        assert sorted(c[1]["source"] for c in forensic_calls) == [1, 14]
        assert all(c[1]["limit"] == app_module._KERNEL_FEED_LIMIT for c in forensic_calls)
        assert all(c[1]["max_bytes"] == app_module._KERNEL_FEED_MAX_BYTES for c in forensic_calls)
        assert doc["feeds"]["wfp"]["records"][0]["record_seq"] == 42
        assert doc["feeds"]["file"]["available"] is True
        before = len(calls)
        app_module._read_kernel_feeds_cached()  # inside TTL: served from cache
        assert len(calls) == before
    finally:
        app_module._reset_snapshot_cache()


def test_web002_kernel_feeds_do_not_cache_pipe_failure(monkeypatch):
    calls = []

    def failing_read(command, payload=None):
        calls.append(command)
        return {}

    monkeypatch.setattr(app_module, "_read", failing_read)
    app_module._reset_snapshot_cache()
    try:
        doc = app_module._read_kernel_feeds_cached()
        assert doc["feeds"]["wfp"]["available"] is False
        assert doc["feeds"]["file"]["integrity"] == "unavailable"
        # A failed read must not pin an empty answer: the next call retries.
        app_module._read_kernel_feeds_cached()
        assert calls.count("forensics.list") == 4
    finally:
        app_module._reset_snapshot_cache()


def test_web002_snapshot_carries_kernel_sensors_without_forensic_feeds(monkeypatch):
    calls = []

    def fake_read(command, payload=None):
        calls.append(command)
        return _queue_doc() if command == "queue.stats" else {}

    monkeypatch.setattr(app_module, "_read", fake_read)
    app_module._reset_snapshot_cache()
    try:
        snap = app_module.snapshot()
        sensors = snap["kernel"]["sensors"]
        assert sensors["wfp"]["rows"] == 20
        assert [e["name"] for e in sensors["ingress"]] == ["capture_wfp", "capture_fim"]
        # The 3s/SSE snapshot path must never carry the ~4s forensic pages.
        assert "forensics.list" not in calls
    finally:
        app_module._reset_snapshot_cache()


def test_web002_api_kernel_endpoint_answers(monkeypatch):
    routes = {rule.rule for rule in app_module.app.url_map.iter_rules()}
    assert "/api/kernel" in routes

    def fake_read(command, payload=None):
        return _queue_doc() if command == "queue.stats" else {}

    monkeypatch.setattr(app_module, "_read", fake_read)
    app_module._reset_snapshot_cache()
    try:
        client = app_module.app.test_client()
        response = client.get("/api/kernel")
        assert response.status_code == 200
        body = response.get_json()
        assert body["schema"] == "aegis.kernel.v1"
        assert body["sensors"]["minifilter"]["dropped"] == 2
        assert set(body["feeds"]) == {"wfp", "file"}
        assert body["feeds"]["wfp"]["available"] is False  # failure labeled, not hidden
    finally:
        app_module._reset_snapshot_cache()


def test_web002_index_page_has_kernel_section():
    client = app_module.app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "Kernel Sensors" in html
    assert "kernelSensors" in html and "kernelFeeds" in html
    assert "/api/kernel" in html
    assert 'href="#kernel"' in html


def test_resource_telemetry_kpis_render_without_fabricating_cpu():
    # RESOURCE-TELEMETRY-001: gauges come from the daemon health block only;
    # a missing/null cpu renders as —, never 0%.
    client = app_module.app.test_client()
    html = client.get("/").get_data(as_text=True)
    assert "CPU (process)" in html and "Memory (process)" in html
    assert "no previous sample" in html
    assert "1 core = 100%" in html


def test_alert_feed_reads_local_file_readonly(tmp_path, monkeypatch):
    # ALERT-FILE-001: the dashboard tails a fixed local file only. All writes
    # stay in tmp_path; no daemon call and no tree state touched.
    path = tmp_path / "alerts.ndjson"
    path.write_text(
        '{"schema":"aegis.alert.v2","ts_ms":100,"runtime_id":"00112233445566778899aabbccddeeff","event_id":1,"rule_id":9006,'
        '"severity":3,"status":"observed","src_ip":"10.0.0.1"}\n'
        + '{"schema":"aegis.alert.v1","ts_ms":99,"event_id":2,"rule_id":9007,"severity":2}\n'
        + "not-json\n"
        + '{"schema":"other","event_id":2}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(app_module, "ALERT_LOG", path)
    result = app_module._read_alert_feed()
    assert result["available"] is True
    assert result["total_scanned"] == 2  # legacy v1 + v2 accepted; malformed + unknown skipped
    assert result["records"][0]["event_id"] == 1
    assert result["records"][0]["runtime_id"] == "00112233445566778899aabbccddeeff"
    assert result["records"][0]["rule_id"] == 9006


def test_alert_feed_missing_file_degrades_honestly(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "ALERT_LOG", tmp_path / "absent.ndjson")
    result = app_module._read_alert_feed()
    assert result["available"] is False
    assert result["records"] == []
    assert result["total_scanned"] == 0


def test_index_page_has_local_alerts_panel_and_no_egress_claim():
    html = app_module.app.test_client().get("/").get_data(as_text=True)
    assert 'id="alerts"' in html and 'href="#alerts"' in html
    assert "Local Alerts" in html
    assert "No egress, no transport, no secrets" in html
    assert "renderAlerts()" in html


def test_api_snapshot_carries_additive_alerts_key(tmp_path, monkeypatch):
    # Hermetic: a running daemon legitimately writes logs/alerts.ndjson, so the
    # global path is not a reliable "no alerts" fixture. Point the evidence log
    # at an absent tmp file to pin the contract (key present, no fabricated
    # rows) regardless of host state.
    monkeypatch.setattr(app_module, "ALERT_LOG", tmp_path / "absent.ndjson")
    app_module._reset_snapshot_cache()
    body = app_module.app.test_client().get("/api/snapshot").get_json()
    assert "alerts" in body
    assert body["alerts"]["records"] == []  # no evidence file, no fabricated rows


def test_alert_writer_source_has_no_egress_surface():
    source = (TOOLS_DIR.parent / "src" / "forensic" / "alert_log.zig").read_text(encoding="utf-8")
    # ROOT-CAUSE-SOAK-FAIL-C01E809-20261130: the fixed path now comes from the
    # single-source module and must stay outside the Windows system tree.
    assert "ALERT_PATH = log_paths.ALERT_PATH" in source
    paths_source = (TOOLS_DIR.parent / "src" / "core" / "log_paths.zig").read_text(encoding="utf-8")
    assert 'ALERT_PATH = "D:\\\\AEGIS\\\\logs\\\\alerts.ndjson"' in paths_source
    # Scan for actual egress APIs, not the word "endpoint" in a comment
    # stating there is none.
    for forbidden in ("AEGIS_SIEM", "std.net", "std.http", "pub const Transport", "socket("):
        assert forbidden not in source


def test_snapshot_carries_advisory_fp_count_from_local_log(tmp_path, monkeypatch):
    # FP-FEEDBACK-001: count comes from the local operator file only; never
    # from detection counters, and never fed back into detection.
    monkeypatch.setenv("AEGIS_LOGS_DIR", str(tmp_path))
    (tmp_path / "fp_feedback.ndjson").write_text(
        '{"schema":"aegis.fp_feedback.v1","ts_ms":1,"event_id":9,"reason":""}\n',
        encoding="utf-8",
    )
    app_module._reset_snapshot_cache()
    payload = app_module.snapshot()
    assert payload["fp_feedback"]["count"] == 1
    assert payload["fp_feedback"]["source"] == "local_log"
    assert payload["fp_feedback"]["advisory"] is True


def test_index_page_labels_fp_marks_as_advisory():
    html = app_module.app.test_client().get("/").get_data(as_text=True)
    assert "FP marks (advisory)" in html
    assert "no detection effect" in html


def test_index_page_describes_detection_only_authority_and_role_gated_admin_actions():
    html = app_module.app.test_client().get("/").get_data(as_text=True)
    assert "read views with role-gated admin actions" in html
    assert "Policy &amp; Host-Effect Status" in html
    assert "admin actions are role-gated by the control plane" in html
    assert "Rust PEP records detection evidence only; host effects are unavailable" in html
    assert "Privileged actions stay behind the Rust PEP" not in html

    source = Path(app_module.__file__).read_text(encoding="utf-8")
    module_contract = source.split("from __future__ import annotations", 1)[0]
    assert "does not authorize host effects" in module_contract
    assert "behind the Rust PEP" not in module_contract


# --- CAPABILITY-MAP-001 / RULES-WRITE-001 --------------------------------
# The console's action surface must be the CLI's surface: a dashboard button
# with no `aegisctl` command behind it would be a second, drifting engine.


def _aegisctl_subcommands() -> set:
    import re
    import subprocess

    proc = subprocess.run(
        [sys.executable, "tools/aegisctl.py", "--help"],
        cwd=str(TOOLS_DIR.parent), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr[-400:]
    # argparse wraps the choice list across lines, so collapse whitespace
    # before matching the {a,b,c} block (a wrapped list would otherwise
    # match only its last fragment and pass the check vacuously).
    flat = re.sub(r"\s+", "", proc.stdout)
    matches = re.findall(r"\{([a-z,-]+)\}", flat)
    assert matches, proc.stdout[:400]
    return set(max(matches, key=len).split(","))


def test_every_capability_names_a_real_cli_subcommand():
    from aegisctl.web_dashboard import capabilities

    known = _aegisctl_subcommands()
    unknown = []
    for row in capabilities.CAPABILITIES:
        cli = row["cli"]
        if cli.startswith("aegisctl "):
            sub = cli.split()[1]
            if sub not in known:
                unknown.append((row["id"], sub))
        elif not cli.startswith(("python tools/", "sc.exe ")):
            unknown.append((row["id"], cli))
    assert not unknown, unknown


def test_capability_roles_are_the_two_real_roles():
    from aegisctl.web_dashboard import capabilities

    roles = {row["role"] for row in capabilities.CAPABILITIES}
    assert roles == {"read", "privileged"}
    grouped = dict(capabilities.by_group())
    assert "Observe" in grouped and "Administer" in grouped


def test_session_reports_the_console_own_privilege():
    from aegisctl.web_dashboard import capabilities

    client = app_module.app.test_client()
    body = client.get("/api/session").get_json()
    assert body["schema"] == "aegis.session.v1"
    assert body["elevated"] is capabilities.is_elevated()
    assert body["role"] == ("privileged" if body["elevated"] else "read")
    assert body["role_label"] in {"ADMINISTRATOR", "USER"}
    # The refusal path must say how to do it from a shell.
    if not body["elevated"]:
        refusal = app_module._admin_gate("aegisctl rules reload")
        assert refusal["error"] == "elevation_required"
        assert refusal["cli"] == "aegisctl rules reload"


# CSRF-ORIGIN-001: the console marks its own state-changing requests.
CONSOLE = {"X-Aegis-Console": "1"}


def test_state_changing_requests_need_the_console_header():
    """A page that reaches loopback cannot mutate without the console marker."""
    client = app_module.app.test_client()
    for path, payload in (
        ("/api/policy/reload", None),
        ("/api/rules/reload", None),
        ("/api/rules/mutate", {"op": "delete", "id": "R0056", "confirm": True}),
        ("/api/sensor/bind", {"iface": "auto"}),
    ):
        response = client.post(path, json=payload) if payload is not None else client.post(path)
        assert response.status_code == 403, path
        body = response.get_json()
        assert body["error"] == "console_header_required", path
        assert body["ok"] is False


def test_state_changing_requests_reject_a_foreign_origin():
    client = app_module.app.test_client()
    response = client.post(
        "/api/policy/reload",
        headers={**CONSOLE, "Origin": "http://evil.example"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"] == "cross_origin_rejected"
    # A same-origin Origin is accepted and reaches the ordinary admin gate.
    ok = client.post(
        "/api/policy/reload",
        headers={**CONSOLE, "Origin": "http://localhost"},
    )
    # A same-origin request is accepted; it may then pass or hit the ordinary
    # admin gate, so it need not carry an "error" key at all.
    assert ok.get_json().get("error") != "cross_origin_rejected"


def test_state_changing_requests_reject_cross_site_fetch_metadata():
    client = app_module.app.test_client()
    response = client.post(
        "/api/policy/reload",
        headers={**CONSOLE, "Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"] == "cross_site_rejected"


def test_state_changing_requests_require_a_json_body():
    """A form post cannot reach a mutation even with the header forged."""
    client = app_module.app.test_client()
    response = client.post(
        "/api/rules/mutate",
        data="op=delete",
        headers={**CONSOLE, "Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"] == "strict_json_required"


def test_reads_are_not_gated_by_the_mutation_guard():
    client = app_module.app.test_client()
    assert client.get("/api/session").status_code == 200


def test_rules_mutation_requires_confirmation():
    client = app_module.app.test_client()
    body = client.post("/api/rules/mutate", json={"op": "update", "id": "R0056", "rule": {"name": "x"}}, headers=CONSOLE).get_json()
    assert body["error"] == "confirmation_required"


def test_rules_mutation_requires_an_id():
    client = app_module.app.test_client()
    body = client.post("/api/rules/mutate", json={"op": "delete", "confirm": True}, headers=CONSOLE).get_json()
    assert body["error"] == "missing_id"


def test_rules_mutation_refuses_without_elevation(monkeypatch):
    monkeypatch.setattr(app_module.capabilities, "is_elevated", lambda: False)
    client = app_module.app.test_client()
    body = client.post(
        "/api/rules/mutate",
        json={"op": "delete", "id": "R0056", "confirm": True},
        headers=CONSOLE,
    ).get_json()
    assert body["error"] == "elevation_required"
    assert body["cli"].startswith("aegisctl rules delete")


def test_rules_mutation_delegates_to_the_cli(monkeypatch):
    """Privileged path: the console shells out to the same entry point."""
    calls: list[list[str]] = []

    def fake_run(args, timeout=45.0):
        calls.append(args)
        return {"ok": True, "exit": 0, "stdout": "ok", "stderr": ""}

    monkeypatch.setattr(app_module.capabilities, "is_elevated", lambda: True)
    monkeypatch.setattr(app_module, "_run_cli", fake_run)
    client = app_module.app.test_client()
    response = client.post(
        "/api/rules/mutate",
        headers=CONSOLE,
        json={
            "op": "add",
            "id": "R9001",
            "confirm": True,
            "rule": {
                "name": "test rule",
                "severity": "High",
                "action": "Alert",
                "match_pattern": "TEST_ONLY",
                "bogus_field": "ignored",
                "target_ports": [80],
            },
        },
    )
    assert response.status_code == 200
    assert calls[0][:3] == ["rules", "add", "--id"]
    assert calls[0][3] == "R9001"
    payload = json.loads(calls[0][5])
    assert payload["rule_id"] == "R9001"
    assert payload["match_pattern"] == "TEST_ONLY"
    assert "bogus_field" not in payload  # browser cannot widen the schema
    assert calls[1] == ["rules", "reload"]  # file write then live swap


def test_rules_mutation_reports_partial_success_when_reload_fails(monkeypatch):
    """W1-01: a written rule whose live reload failed is not HTTP 200."""
    calls: list[list[str]] = []

    def fake_run(args, timeout=45.0):
        calls.append(args)
        if args == ["rules", "reload"]:
            return {"ok": False, "exit": 3, "stdout": "", "stderr": "reload refused"}
        return {"ok": True, "exit": 0, "stdout": "written", "stderr": ""}

    monkeypatch.setattr(app_module.capabilities, "is_elevated", lambda: True)
    monkeypatch.setattr(app_module, "_run_cli", fake_run)
    client = app_module.app.test_client()
    response = client.post(
        "/api/rules/mutate",
        headers=CONSOLE,
        json={
            "op": "delete",
            "id": "R9001",
            "confirm": True,
        },
    )
    body = response.get_json()
    assert response.status_code != 200
    assert body["ok"] is False
    assert body["partial"] is True
    assert body["error"] == "reload_failed"
    assert body["result"]["ok"] is True
    assert body["reload"]["ok"] is False
    assert calls == [["rules", "delete", "--id", "R9001"], ["rules", "reload"]]


def test_rules_mutation_success_and_failed_write_are_distinct(monkeypatch):
    """W1-01: only written + reloaded is ok/partial=False/HTTP 200."""
    monkeypatch.setattr(app_module.capabilities, "is_elevated", lambda: True)
    monkeypatch.setattr(app_module, "_run_cli", lambda args, timeout=45.0: {
        "ok": True, "exit": 0, "stdout": "ok", "stderr": "",
    })
    client = app_module.app.test_client()
    ok = client.post(
        "/api/rules/mutate",
        headers=CONSOLE,
        json={"op": "delete", "id": "R9002", "confirm": True},
    )
    body = ok.get_json()
    assert ok.status_code == 200
    assert body["ok"] is True
    assert body["partial"] is False
    assert "error" not in body

    monkeypatch.setattr(app_module, "_run_cli", lambda args, timeout=45.0: {
        "ok": False, "exit": 1, "stdout": "", "stderr": "validation failed",
    })
    failed = client.post(
        "/api/rules/mutate",
        headers=CONSOLE,
        json={"op": "delete", "id": "R9002", "confirm": True},
    )
    failed_body = failed.get_json()
    assert failed.status_code == 409
    assert failed_body["ok"] is False
    assert failed_body["partial"] is False
    assert failed_body["reload"] is None


def test_threat_posture_is_severity_weighted_not_volume():
    """DEFCON-SEVERITY-001: raw record volume must never move the level.

    The old ladder fired DEFCON 3 at `total >= 5` detections, so a quiet host
    whose informational rules logged five rows read HIGH indefinitely. Twenty
    low/info records and zero severity signals is DEFCON 5.
    """
    app_module = _load_app()
    records = [
        {"severity": "low", "action": "Alert", "rule_id": f"R{i}"} for i in range(20)
    ]
    posture = app_module._threat_posture(records)
    assert posture["defcon"] == 5
    assert posture["label"] == "SAFE"
    assert posture["records"] == 20
    assert posture["basis"].startswith("derived from evidence log")


def test_threat_posture_ladder_rungs_match_control_defcon():
    """The Python fallback ladder is the Zig ladder (critical/high/medium)."""
    app_module = _load_app()

    def level(sev, n):
        return app_module._threat_posture([{"severity": sev, "rule_id": "R1"}] * n)["defcon"]

    assert level("critical", 1) == 3
    assert level("critical", 5) == 2
    assert level("critical", 10) == 1
    assert level("high", 1) == 4
    assert level("high", 5) == 3
    assert level("high", 25) == 2
    assert level("medium", 1) == 4
    assert level("medium", 25) == 3


def test_threat_posture_daemon_authority_carries_ladder_inputs():
    """Daemon DEFCON wins, and its own inputs are surfaced for the UI."""
    app_module = _load_app()
    health = {
        "defcon_level": 5,
        "defcon_label": "SAFE",
        "defcon_critical": 0,
        "defcon_high": 0,
        "defcon_medium": 0,
    }
    posture = app_module._threat_posture([], health)
    assert posture["defcon"] == 5
    assert posture["label"] == "SAFE"
    assert posture["ladder_inputs"] == {"critical": 0, "high": 0, "medium": 0}
    assert posture["basis"].startswith("daemon authority")


def test_components_endpoint_is_deep_and_cached(monkeypatch):
    """COMPONENTS-PROBE-001: /api/components probes deeply, then serves cache."""
    app_module = _load_app()
    app_module._reset_components_cache()
    calls = []

    def fake_probe(health, deep=False):
        calls.append(deep)
        return [{"id": "core", "name": "AEGIS Core", "status": "running",
                 "required": True, "detail": "service + daemon RUNNING"}]

    monkeypatch.setattr(app_module, "get_health_payload", lambda: {"state": "RUNNING"})
    monkeypatch.setattr(app_module, "components_status", fake_probe)
    client = app_module.app.test_client()
    first = client.get("/api/components").get_json()
    second = client.get("/api/components").get_json()
    assert first["available"] is True and first["probe"] == "deep"
    assert first["components"][0]["status"] == "running"
    assert second["generated_at_ms"] == first["generated_at_ms"]
    assert calls == [True]  # deep once, cache afterwards


def test_evidence_endpoint_reports_chain_and_policy_verdicts(monkeypatch):
    """EVIDENCE-VIEW-001: the custody panel is backed by the CLI verdicts."""
    app_module = _load_app()
    app_module._reset_evidence_cache()
    calls = []
    payload = {
        "verified": True,
        "records": 10,
        "retained": 4,
        "capacity_slots": 16,
        "oldest_record_seq": 7,
        "valid": True,
        "policies_checked": 6,
        "policies": {"valid": False, "reason": "SIDECAR_ABSENT", "anchors": "none", "sidecar": False},
        "records": [{"record_seq": 7}, {"record_seq": 8}],
    }

    def fake_run(args, timeout=60.0):
        calls.append(args)
        return {"ok": True, "exit": 0, "stdout": json.dumps(payload), "stderr": ""}

    monkeypatch.setattr(app_module, "_run_cli", fake_run)
    monkeypatch.setattr(app_module, "_read", lambda command: {"policies_loaded": 6})
    client = app_module.app.test_client()
    first = client.get("/api/evidence").get_json()
    assert first["forensic_chain"]["verified"] is True
    assert first["forensic_chain"]["retained"] == 4
    assert first["policy_validate"]["valid"] is True
    assert first["policy_verify"]["policies"]["reason"] == "SIDECAR_ABSENT"
    assert first["policy_set"]["policies_loaded"] == 6
    before = len(calls)
    second = client.get("/api/evidence").get_json()
    assert len(calls) == before  # cached for the TTL
    assert second["generated_at_ms"] == first["generated_at_ms"]


def test_policy_reload_is_admin_gated(monkeypatch):
    """The only policy mutation the console offers needs an elevated session."""
    app_module = _load_app()
    calls = []

    def fake_run(args, timeout=60.0):
        calls.append(args)
        return {"ok": True, "exit": 0, "stdout": "reloaded", "stderr": ""}

    monkeypatch.setattr(app_module, "_run_cli", fake_run)
    client = app_module.app.test_client()
    monkeypatch.setattr(app_module.capabilities, "is_elevated", lambda: False)
    denied = client.post("/api/policy/reload", headers=CONSOLE)
    assert denied.status_code == 403
    assert calls == []
    monkeypatch.setattr(app_module.capabilities, "is_elevated", lambda: True)
    allowed = client.post("/api/policy/reload", headers=CONSOLE)
    assert allowed.status_code == 200
    assert calls == [["policy", "reload"]]


# REL-GATE-VIEW-001: the release gate board + soak progress panel is a
# read-only projection of release/release-status.json and the newest
# admin-evidence/e5-soak-*/check-*.json the owner's monitor wrote. The
# dashboard never writes these files and never touches the running services.

def test_release_gates_read_board_and_newest_soak_check(tmp_path, monkeypatch):
    app_module._reset_snapshot_cache()
    monkeypatch.setattr(app_module, "RELEASE_STATUS_PATH", tmp_path / "release-status.json")
    monkeypatch.setattr(app_module, "SOAK_EVIDENCE_ROOT", tmp_path / "admin-evidence")
    app_module._release_cache["at"] = 0.0
    app_module._release_cache["doc"] = None
    (tmp_path / "release-status.json").write_text(
        json.dumps({"current_head_board": {
            "build_source": "bc213cc",
            "gates_passed": 5,
            "gates_total": 6,
            "shippable": False,
            "release_signature": "PASS — signed",
            "evidence_boundary": "E5-18 NOT_PROVEN",
        }}),
        encoding="utf-8",
    )
    soak_dir = tmp_path / "admin-evidence" / "e5-soak-20261211"
    soak_dir.mkdir(parents=True)
    old = soak_dir / "check-20261211-201552.json"
    new = soak_dir / "check-20261211-211607.json"
    new.write_text(json.dumps({
        "verdict": "IN_PROGRESS",
        "soak_start": "2026-12-11T18:54:04",
        "checked_at": "2026-12-11T21:16:07",
        "elapsed_hours": 2.37,
        "required_hours": 24.0,
        "daemon_state": "RUNNING",
        "services": {"AegisNids": "RUNNING", "AegisAggregator": "STOPPED"},
        "problems": [],
    }), encoding="utf-8")
    old.write_text(json.dumps({"elapsed_hours": 0.5}), encoding="utf-8")
    os.utime(old, (1, 1))  # older by mtime: newest-wins must pick the other

    gates = app_module._read_release_gates()

    assert gates["available"] is True
    assert gates["gates_passed"] == 5 and gates["gates_total"] == 6
    assert [g["name"] for g in gates["gates"]] == ["release_signature", "evidence_boundary"]
    soak = gates["soak"]
    assert soak["available"] is True
    assert soak["elapsed_hours"] == 2.37
    assert soak["remaining_hours"] == 24.0 - 2.37
    assert soak["services_running"] == 1 and soak["services_total"] == 2
    app_module._reset_snapshot_cache()


def test_release_gates_missing_files_degrade_honestly(tmp_path, monkeypatch):
    app_module._reset_snapshot_cache()
    monkeypatch.setattr(app_module, "RELEASE_STATUS_PATH", tmp_path / "absent.json")
    monkeypatch.setattr(app_module, "SOAK_EVIDENCE_ROOT", tmp_path / "admin-evidence")
    app_module._release_cache["at"] = 0.0
    app_module._release_cache["doc"] = None

    gates = app_module._read_release_gates()

    assert gates["available"] is False  # gap shown, never guessed
    app_module._reset_snapshot_cache()


def test_snapshot_carries_additive_release_key(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_LOGS_DIR", str(tmp_path))
    app_module._reset_snapshot_cache()
    monkeypatch.setattr(app_module, "_read_release_gates", lambda: {"available": False})
    payload = app_module.snapshot()
    assert "release" in payload
    assert payload["release"]["available"] is False
    app_module._reset_snapshot_cache()


def test_index_page_has_release_panel_with_read_only_note():
    html = app_module.app.test_client().get("/").get_data(as_text=True)
    assert 'id="release"' in html
    assert "Release Gates" in html
    assert "24h soak progress" in html
    assert "never writes these files and never touches the running services" in html
    # The release status file stays the single gate authority.
    assert "release/release-status.json" in html


def test_index_feed_resolves_rule_hashes_like_kernel_tables():
    # Feed rows use the same hash->catalog mapping as the kernel tables
    # (ruleNameByHash/fnv1a32), with a non-numeric raw-id fallback.
    html = app_module.app.test_client().get("/").get_data(as_text=True)
    assert "function feedRuleCell" in html
    assert "feedRuleCell(i.rule_id,byHash)" in html
