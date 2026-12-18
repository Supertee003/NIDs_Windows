"""Contract tests for tools/soak_monitor_guard.py (Phase 1 / MUT-style pins).

These pin the fail-closed semantics the soak monitor depends on, including the
exact defect observed in window e5-soak-20261215: a stale latch from a prior
window must keep failing every subsequent check, and an unexpected checker exit
code (e.g. 1 with verdict PASS) must never bless a soak.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
from datetime import datetime, timedelta, timezone

import pytest

GUARD = pathlib.Path(__file__).resolve().parents[2] / "tools" / "soak_monitor_guard.py"
_spec = importlib.util.spec_from_file_location("soak_monitor_guard", GUARD)
guard = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("soak_monitor_guard", guard)
_spec.loader.exec_module(guard)

START = "2026-12-15T16:34:00+07:00"
START_DT = datetime.fromisoformat(START)


def _report(verdict: str, elapsed: float, checked_at: str | None = None) -> dict:
    if checked_at is None:
        checked_at = (START_DT + timedelta(hours=elapsed)).isoformat()
    counters = {k: 0 for k in (
        "queue_dropped_total", "nose_frames_rejected", "nose_frames_dropped",
        "nose_pipe_errors", "minifilter_ring_dropped", "minifilter_pipeline_dropped",
    )}
    return {
        "verdict": verdict,
        "soak_start": START,
        "checked_at": checked_at,
        "elapsed_hours": elapsed,
        "required_hours": 24.0,
        "services": {s: "RUNNING" for s in (
            "AegisNids", "AegisAggregator", "AegisWfp", "AegisMinifilter")},
        "daemon_uptime_hours": elapsed,
        "daemon_state": "RUNNING",
        "daemon_health_state": "RUNNING",
        "data_integrity": dict(counters),
        "shed_overload": 0,
        "loss_budget": 0,
        "shed_budget": 0,
        "scm_restarts": [],
        "problems": [],
        "baseline": {"recorded_at": START, "data_integrity": dict(counters),
                     "shed_overload": 0},
        "counters_absolute": {**counters, "shed_overload": 0},
        "counters_delta": {**counters, "shed_overload": 0},
    }


def _run(tmp_path: pathlib.Path, exit_code: int, report: dict, latch: dict | None = None):
    latch_file = tmp_path / "failure-latch.json"
    if latch is not None:
        latch_file.write_text(json.dumps(latch), encoding="utf-8")
    return guard.evaluate_run(
        exit_code=exit_code,
        report=report,
        disk_free_bytes=50_000_000_000,
        disk_floor_bytes=10_000_000_000,
        expected_start=START,
        latch_path=latch_file,
    )


def test_healthy_pass_at_24h(tmp_path: pathlib.Path) -> None:
    r = _run(tmp_path, 0, _report("PASS", 24.33))
    assert r["exit_code"] == 0 and not r["failed"] and not r["latched"]


def test_healthy_in_progress(tmp_path: pathlib.Path) -> None:
    r = _run(tmp_path, 2, _report("IN_PROGRESS", 0.33))
    assert r["exit_code"] == 0 and not r["failed"]


def test_unexpected_exit_code_with_pass_verdict_fails(tmp_path: pathlib.Path) -> None:
    """The observed e5-soak-20261215 signature: checker exit 1 with PASS report."""
    r = _run(tmp_path, 1, _report("PASS", 29.0))
    assert r["exit_code"] == 1 and r["failed"]
    assert any("unexpected exit code" in x for x in r["reasons"])


def test_foreign_window_latch_fails_every_subsequent_check(tmp_path: pathlib.Path) -> None:
    """The root cause of the poisoned window: a latch from a DIFFERENT soak_start."""
    foreign = {"soak_start": "2026-12-15T15:43:45+07:00",
               "first_failure": {"reasons": ["checker reported FAIL"]}}
    r = _run(tmp_path, 0, _report("PASS", 24.33), latch=foreign)
    assert r["exit_code"] == 1 and r["failed"] and r["latched"]
    assert r["latch_reason"] == "failure latch does not identify the active soak window"


def test_same_window_latch_is_sticky(tmp_path: pathlib.Path) -> None:
    latch = {"soak_start": START, "first_failure": {"reasons": ["checker reported FAIL"]}}
    r = _run(tmp_path, 0, _report("PASS", 24.33), latch=latch)
    assert r["exit_code"] == 1 and r["failed"]
    assert r["latch_reason"] == "a failure was previously latched for this soak window"


def test_pass_before_24h_boundary_fails(tmp_path: pathlib.Path) -> None:
    r = _run(tmp_path, 0, _report("PASS", 23.9))
    assert r["exit_code"] == 1 and r["failed"]


def test_in_progress_at_24h_fails(tmp_path: pathlib.Path) -> None:
    r = _run(tmp_path, 2, _report("IN_PROGRESS", 24.5))
    assert r["exit_code"] == 1 and r["failed"]


def test_in_progress_at_boundary_grace_no_latch(tmp_path: pathlib.Path) -> None:
    # 2026-12-18 double occurrence: the first pass crossing 24.0h can still
    # read IN_PROGRESS while the next pass reports a clean PASS. The guard
    # must not latch that boundary pass (one 20-min monitor interval grace).
    for elapsed in (24.0, 24.1, 24.33):
        r = _run(tmp_path, 2, _report("IN_PROGRESS", elapsed))
        assert r["exit_code"] == 0 and not r["failed"], (elapsed, r)


def test_in_progress_past_boundary_grace_fails(tmp_path: pathlib.Path) -> None:
    # Stuck protection preserved: IN_PROGRESS persisting past required+grace
    # (24.0 + 1/3h) still latches fail-closed.
    r = _run(tmp_path, 2, _report("IN_PROGRESS", 24.34))
    assert r["exit_code"] == 1 and r["failed"]


def test_report_start_mismatch_fails(tmp_path: pathlib.Path) -> None:
    rep = _report("PASS", 24.33)
    rep["soak_start"] = "2026-12-14T00:00:00+07:00"
    r = _run(tmp_path, 0, rep)
    assert r["exit_code"] == 1 and r["failed"]


def test_elapsed_timestamp_conflict_fails(tmp_path: pathlib.Path) -> None:
    bad_at = (START_DT + timedelta(hours=2)).isoformat()
    rep = _report("PASS", 24.33, checked_at=bad_at)
    r = _run(tmp_path, 0, rep)
    assert r["exit_code"] == 1 and r["failed"]
    assert any("conflicts with checked_at" in x for x in r["reasons"])


def test_problems_with_nonfailure_exit_fails(tmp_path: pathlib.Path) -> None:
    rep = _report("PASS", 24.33)
    rep["problems"] = ["something went wrong"]
    r = _run(tmp_path, 0, rep)
    assert r["exit_code"] == 1 and r["failed"]


def test_disk_below_floor_fails(tmp_path: pathlib.Path) -> None:
    r = guard.evaluate_run(
        exit_code=0, report=_report("PASS", 24.33),
        disk_free_bytes=5_000_000_000, disk_floor_bytes=10_000_000_000,
        expected_start=START, latch_path=tmp_path / "l.json",
    )
    assert r["exit_code"] == 1 and r["failed"]
    assert any("below floor" in x for x in r["reasons"])


def test_checker_fail_exit_latches_for_the_window(tmp_path: pathlib.Path) -> None:
    latch_file = tmp_path / "failure-latch.json"
    r1 = guard.evaluate_run(
        exit_code=3, report=_report("FAIL", 0.67),
        disk_free_bytes=50_000_000_000, disk_floor_bytes=10_000_000_000,
        expected_start=START, latch_path=latch_file,
    )
    assert r1["exit_code"] == 1
    stored = json.loads(latch_file.read_text(encoding="utf-8"))
    assert stored["soak_start"] == START  # latch is BOUND to this window
    r2 = guard.evaluate_run(
        exit_code=0, report=_report("PASS", 24.33),
        disk_free_bytes=50_000_000_000, disk_floor_bytes=10_000_000_000,
        expected_start=START, latch_path=latch_file,
    )
    assert r2["exit_code"] == 1 and r2["latched"]  # sticky within the same window
