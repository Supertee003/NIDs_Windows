"""Control-pipe retry: contention backoff, dead-daemon bound.

The daemon serves one control client at a time, so concurrent queriers
(dashboard refresh, web snapshots, pytest live tests, operator scans)
collide routinely — plus a full-ring verify can hold the instance for
seconds under load. Pins:
  - transient None answers are retried with backoff and then succeed
    (7 attempts, ~3s worst; attempts counted exactly). A full-suite run
    measured a second-scale hold (whole-ring verify) being reported as a dead
    daemon at the old ~0.75s envelope.
  - a dead daemon still resolves to None (bounded wait, no hang).
No daemon, no pipe, no sleeps beyond milliseconds (backoff is real
time: attempts are few and delays tiny by construction).
"""
from __future__ import annotations

from tools.aegisctl.api import control_api


def test_retry_succeeds_after_transient_failures(monkeypatch):
    calls = {"n": 0}

    def flaky(command, payload=None):
        calls["n"] += 1
        if calls["n"] < 3:
            return None
        return {"ok": True}

    monkeypatch.setattr(control_api, "_query_daemon", flaky)
    assert control_api._query_daemon_retry("system.health") == {"ok": True}
    assert calls["n"] == 3


def test_retry_gives_up_after_seven_attempts(monkeypatch):
    calls = {"n": 0}

    def dead(command, payload=None):
        calls["n"] += 1
        return None

    monkeypatch.setattr(control_api, "_query_daemon", dead)
    assert control_api._query_daemon_retry("system.health") is None
    assert calls["n"] == 7


def test_absent_pipe_fails_fast_but_busy_pipe_still_backs_off(monkeypatch):
    """Absence is not contention: a missing pipe must not pay the backoff.

    `aegisctl status` makes several calls, so ~2.35 s of backoff per call on a
    host without the daemon summed past the 10 s the contract tests allow and
    status read as hung instead of unavailable (CI, 2026-12-08).
    """
    calls = {"n": 0}

    def absent(command, payload=None):
        calls["n"] += 1
        control_api._PIPE_PROBE_SEQ += 1
        control_api._LAST_PIPE_ERROR = control_api._ERROR_FILE_NOT_FOUND
        return None

    monkeypatch.setattr(control_api, "_query_daemon", absent)
    assert control_api._query_daemon_retry("system.health") is None
    assert calls["n"] == 1

    busy_calls = {"n": 0}

    def busy(command, payload=None):
        busy_calls["n"] += 1
        control_api._PIPE_PROBE_SEQ += 1
        control_api._LAST_PIPE_ERROR = 231  # ERROR_PIPE_BUSY
        return None

    monkeypatch.setattr(control_api.time, "sleep", lambda _s: None)
    monkeypatch.setattr(control_api, "_query_daemon", busy)
    assert control_api._query_daemon_retry("system.health") is None
    assert busy_calls["n"] == 1 + 6, "a busy pipe must still get every retry"


def test_latency_probe_counts_and_orders(monkeypatch):
    # Deterministic: mocked replies, real clock only for ordering math
    # (p50 <= p99 <= max must hold on any data).
    calls = {"n": 0}

    def ok3(command, payload=None):
        calls["n"] += 1
        return {"state": "RUNNING"} if calls["n"] <= 3 else None

    monkeypatch.setattr(control_api, "query_control", ok3)
    doc = control_api.pipe_latency_probe(5)
    assert doc["rounds"] == 5 and doc["ok"] == 3 and doc["failed"] == 2
    assert doc["p50_ms"] <= doc["p99_ms"] <= doc["max_ms"]
    assert doc["capped"] is False


def test_health_data_integrity_projects_loss_budget():
    # LOSS-BUDGET-001: the daemon's additive field must survive the CLI
    # projection, or `aegisctl health` hides the envelope the daemon honours.
    out = control_api._daemon_data_integrity(
        {"data_integrity": {"queue_dropped_total": 2, "loss_budget": 3500}}
    )
    assert out == {"queue_dropped_total": 2, "loss_budget": 3500}

    # Malformed/negative values are omitted, not turned into a misleading 0.
    out = control_api._daemon_data_integrity(
        {"data_integrity": {"queue_dropped_total": -1, "loss_budget": True}}
    )
    assert out == {}


def test_health_projects_nose_drop_causes_as_subsets():
    out = control_api._daemon_data_integrity(
        {
            "data_integrity": {
                "nose_frames_dropped": 4,
                "nose_frames_dropped_framing": 1,
                "nose_frames_dropped_midframe": 1,
                "nose_frames_dropped_shape": 1,
                "nose_frames_dropped_capacity": 1,
            }
        }
    )
    assert out == {
        "nose_frames_dropped": 4,
        "nose_frames_dropped_framing": 1,
        "nose_frames_dropped_midframe": 1,
        "nose_frames_dropped_shape": 1,
        "nose_frames_dropped_capacity": 1,
    }


def test_health_projects_detector_degradation_without_fabricating_zero():
    out = control_api._daemon_detector_degradation(
        {
            "detector_degradation": {
                "correlator_errors": 1,
                "anomaly_detector_errors": 2,
                "threat_tracker_errors": 3,
                "unknown": 9,
            }
        }
    )
    assert out == {
        "correlator_errors": 1,
        "anomaly_detector_errors": 2,
        "threat_tracker_errors": 3,
    }
    assert control_api._daemon_detector_degradation({}) == {}
    assert control_api._daemon_detector_degradation(
        {"detector_degradation": {"correlator_errors": True}}
    ) == {}


def test_latency_probe_caps_rounds_and_survives_total_failure(monkeypatch):
    calls = {"n": 0}

    def count(command, payload=None):
        calls["n"] += 1
        return {"state": "RUNNING"}

    monkeypatch.setattr(control_api, "query_control", count)
    doc = control_api.pipe_latency_probe(10000)
    assert doc["rounds"] == 100 and calls["n"] == 100
    assert doc["capped"] is True

    def dead(command, payload=None):
        return None

    monkeypatch.setattr(control_api, "query_control", dead)
    doc = control_api.pipe_latency_probe(3)
    assert doc["ok"] == 0 and doc["failed"] == 3
    assert doc["p50_ms"] is None and doc["max_ms"] is None
