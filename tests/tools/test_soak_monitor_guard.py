from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tools.soak_monitor_guard import evaluate_run


START = "2026-12-03T10:38:22"


def report(verdict: str = "IN_PROGRESS", **over) -> dict:
    value = {
        "verdict": verdict,
        "soak_start": START,
        "checked_at": "2026-12-03T10:51:02",
        "elapsed_hours": 0.21,
        "required_hours": 24.0,
        "services": {
            "AegisNids": "RUNNING",
            "AegisAggregator": "RUNNING",
            "AegisWfp": "RUNNING",
            "AegisMinifilter": "RUNNING",
        },
        "daemon_uptime_hours": 1.0,
        "daemon_state": "RUNNING",
        "daemon_health_state": "HEALTHY",
        "data_integrity": {
            "queue_dropped_total": 0,
            "nose_frames_rejected": 0,
            "nose_frames_dropped": 0,
            "nose_pipe_errors": 0,
            "minifilter_ring_dropped": 0,
            "minifilter_pipeline_dropped": 0,
        },
        "shed_overload": 0,
        "loss_budget": 0,
        "shed_budget": 0,
        "scm_restarts": [],
        "problems": [],
        "baseline": {
            "recorded_at": START,
            "data_integrity": {
                "queue_dropped_total": 0,
                "nose_frames_rejected": 0,
                "nose_frames_dropped": 0,
                "nose_pipe_errors": 0,
                "minifilter_ring_dropped": 0,
                "minifilter_pipeline_dropped": 0,
            },
            "shed_overload": 0,
        },
        "counters_absolute": {
            "queue_dropped_total": 0,
            "nose_frames_rejected": 0,
            "nose_frames_dropped": 0,
            "nose_pipe_errors": 0,
            "minifilter_ring_dropped": 0,
            "minifilter_pipeline_dropped": 0,
            "shed_overload": 0,
        },
        "counters_delta": {
            "queue_dropped_total": 0,
            "nose_frames_rejected": 0,
            "nose_frames_dropped": 0,
            "nose_pipe_errors": 0,
            "minifilter_ring_dropped": 0,
            "minifilter_pipeline_dropped": 0,
            "shed_overload": 0,
        },
    }
    value.update(over)
    return value


def run_guard(tmp_path: Path, *, exit_code: int | None, payload: dict | None,
              disk_free: int | None = 20, disk_floor: int = 10) -> tuple[int, Path]:
    latch = tmp_path / "failure-latch.json"
    result = evaluate_run(
        exit_code=exit_code,
        report=payload,
        disk_free_bytes=disk_free,
        disk_floor_bytes=disk_floor,
        expected_start=START,
        latch_path=latch,
    )
    return result["exit_code"], latch


def test_pass_and_in_progress_are_the_only_nonterminal_successes(tmp_path: Path) -> None:
    pass_report = report(
        "PASS", checked_at="2026-12-04T10:44:22", elapsed_hours=24.1
    )
    code, latch = run_guard(tmp_path, exit_code=0, payload=pass_report)
    assert code == 0
    assert not latch.exists()

    pending = tmp_path / "pending"
    code, latch = run_guard(pending, exit_code=2, payload=report())
    assert code == 0
    assert not latch.exists()


def test_unexpected_checker_exit_is_fail_closed_and_latched(tmp_path: Path) -> None:
    code, latch = run_guard(tmp_path, exit_code=1, payload=None)
    assert code != 0
    evidence = json.loads(latch.read_text(encoding="utf-8"))
    assert evidence["soak_start"] == START
    assert any("exit code" in reason.lower() for reason in evidence["first_failure"]["reasons"])


def test_exit_code_and_report_verdict_must_agree(tmp_path: Path) -> None:
    code, latch = run_guard(tmp_path, exit_code=2, payload=report("FAIL", problems=["restart"]))
    assert code != 0
    assert latch.exists()


def test_disk_floor_breach_is_latched_even_during_clean_progress(tmp_path: Path) -> None:
    code, latch = run_guard(tmp_path, exit_code=2, payload=report(), disk_free=9, disk_floor=10)
    assert code != 0
    evidence = json.loads(latch.read_text(encoding="utf-8"))
    assert any("disk" in reason.lower() for reason in evidence["first_failure"]["reasons"])


def test_prior_failure_cannot_be_cleared_by_a_later_clean_sample(tmp_path: Path) -> None:
    fail_report = report("FAIL", problems=["daemon reports DEGRADED"])
    code, latch = run_guard(tmp_path, exit_code=3, payload=fail_report)
    assert code != 0
    first = json.loads(latch.read_text(encoding="utf-8"))

    code, same_latch = run_guard(tmp_path, exit_code=2, payload=report())
    assert same_latch == latch
    assert code != 0
    assert json.loads(latch.read_text(encoding="utf-8")) == first


def test_report_from_another_window_is_rejected(tmp_path: Path) -> None:
    code, latch = run_guard(tmp_path, exit_code=2, payload=report(soak_start="2026-12-02T06:10:22"))
    assert code != 0
    assert latch.exists()


def test_missing_disk_measurement_fails_closed(tmp_path: Path) -> None:
    code, latch = run_guard(tmp_path, exit_code=2, payload=report(), disk_free=None)
    assert code != 0
    assert latch.exists()


def test_in_progress_report_requires_valid_timing_fields(tmp_path: Path) -> None:
    malformed = report()
    malformed.pop("elapsed_hours")
    code, latch = run_guard(tmp_path, exit_code=2, payload=malformed)
    assert code != 0
    assert latch.exists()


def test_report_schema_is_required_and_typed(tmp_path: Path) -> None:
    malformed = report()
    malformed.pop("services")
    malformed["loss_budget"] = "zero"
    code, latch = run_guard(tmp_path, exit_code=2, payload=malformed)
    assert code != 0
    evidence = json.loads(latch.read_text(encoding="utf-8"))
    reasons = " ".join(evidence["first_failure"]["reasons"])
    assert "missing required fields" in reasons
    assert "loss_budget" in reasons


def test_pass_report_cannot_claim_24_hours_before_its_timestamp(tmp_path: Path) -> None:
    premature = report("PASS", elapsed_hours=24.1)
    code, latch = run_guard(tmp_path, exit_code=0, payload=premature)
    assert code != 0
    assert latch.exists()


def test_in_progress_report_cannot_outlive_the_24_hour_window(tmp_path: Path) -> None:
    stale = report("IN_PROGRESS", checked_at="2026-12-04T10:40:00")
    code, latch = run_guard(tmp_path, exit_code=2, payload=stale)
    assert code != 0
    assert latch.exists()


def test_latch_lookup_permission_error_fails_closed(tmp_path: Path, monkeypatch) -> None:
    latch = tmp_path / "failure-latch.json"
    original_stat = Path.stat

    def denied_stat(path: Path, *args, **kwargs):
        if path == latch:
            raise PermissionError("access denied")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", denied_stat)
    result = evaluate_run(
        exit_code=2,
        report=report(),
        disk_free_bytes=20,
        disk_floor_bytes=10,
        expected_start=START,
        latch_path=latch,
    )
    assert result["exit_code"] != 0
    assert "latch" in (result["latch_reason"] or "").lower()


def test_concurrent_failures_preserve_one_first_writer(tmp_path: Path) -> None:
    latch = tmp_path / "failure-latch.json"

    def write_failure(index: int) -> dict:
        return evaluate_run(
            exit_code=3,
            report=report("FAIL", problems=[f"failure-{index}"]),
            disk_free_bytes=20,
            disk_floor_bytes=10,
            expected_start=START,
            latch_path=latch,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(write_failure, range(8)))

    assert all(result["exit_code"] != 0 for result in results)
    evidence = json.loads(latch.read_text(encoding="utf-8"))
    assert evidence["first_failure"]["reasons"] == ["checker reported FAIL"]


def test_report_requires_complete_checker_output_schema(tmp_path: Path) -> None:
    malformed = report()
    malformed.pop("counters_delta")
    malformed["services"] = {"AegisNids": "RUNNING"}
    malformed["data_integrity"].pop("minifilter_pipeline_dropped")

    code, latch = run_guard(tmp_path, exit_code=2, payload=malformed)

    assert code != 0
    evidence = json.loads(latch.read_text(encoding="utf-8"))
    reasons = " ".join(evidence["first_failure"]["reasons"])
    assert "counters_delta" in reasons
    assert "services" in reasons
    assert "data_integrity" in reasons
