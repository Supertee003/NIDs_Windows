"""Fail-closed gate for the scheduled soak monitor.

The guard sits between ``host_soak_check.py`` and Task Scheduler. Only the
checker contract's (0, PASS) and (2, IN_PROGRESS) pairs are non-failures.
Any unexpected result, invalid report, disk-floor breach, or prior failure
latches this soak window as failed. A new soak uses a different latch path.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import pathlib
import sys
from typing import Any


_EXPECTED_VERDICTS = {0: "PASS", 2: "IN_PROGRESS", 3: "FAIL"}
# Boundary grace (2026-12-18, twice-observed contract void): the pass that
# first crosses 24.0h can still report IN_PROGRESS (checker/verdict and
# guard/elapsed are computed at slightly different instants), and the next
# pass reports a clean PASS. Latching on that first boundary pass voided
# two checker-PASS windows (e5-soak-20261215 and e5-soak-20261217-postboot,
# both PASS at 24.33h). One monitor interval (20 min) of grace keeps the
# stuck-window protection: IN_PROGRESS persisting past required+grace latches.
_BOUNDARY_GRACE_HOURS = 1.0 / 3.0
_REQUIRED_SERVICES = {
    "AegisNids", "AegisAggregator", "AegisWfp", "AegisMinifilter"
}
_LOSS_COUNTERS = {
    "queue_dropped_total", "nose_frames_rejected", "nose_frames_dropped",
    "nose_pipe_errors", "minifilter_ring_dropped", "minifilter_pipeline_dropped",
}
_REQUIRED_REPORT_KEYS = {
    "verdict", "soak_start", "checked_at", "elapsed_hours", "required_hours",
    "services", "daemon_uptime_hours", "daemon_state", "daemon_health_state",
    "data_integrity", "shed_overload", "loss_budget", "shed_budget",
    "scm_restarts", "problems", "baseline", "counters_absolute", "counters_delta",
}


def _report_schema_problems(report: dict[str, Any]) -> list[str]:
    """Validate the producer's report shape before applying semantic checks."""
    problems: list[str] = []
    missing = sorted(_REQUIRED_REPORT_KEYS.difference(report))
    if missing:
        problems.append("checker report is missing required fields: " + ", ".join(missing))
    if not isinstance(report.get("verdict"), str):
        problems.append("checker report verdict must be a string")
    elif report["verdict"] not in {"PASS", "IN_PROGRESS", "FAIL"}:
        problems.append("checker report verdict is not recognized")
    for key in ("soak_start", "checked_at"):
        if not isinstance(report.get(key), str):
            problems.append(f"checker report {key} must be a string")
    for key in ("elapsed_hours", "required_hours"):
        value = report.get(key)
        if type(value) not in (int, float) or not math.isfinite(value):
            problems.append(f"checker report {key} must be a finite number")
    services = report.get("services")
    if (
        not isinstance(services, dict)
        or set(services) != _REQUIRED_SERVICES
        or any(not isinstance(value, str) or not value for value in services.values())
    ):
        problems.append("checker report services must contain all required service states")
    for key in ("daemon_state", "daemon_health_state"):
        if report.get(key) is not None and not isinstance(report[key], str):
            problems.append(f"checker report {key} must be a string or null")
    uptime = report.get("daemon_uptime_hours")
    if uptime is not None and (type(uptime) not in (int, float) or not math.isfinite(uptime)):
        problems.append("checker report daemon_uptime_hours must be a finite number or null")
    integrity = report.get("data_integrity")
    if not isinstance(integrity, dict):
        problems.append("checker report data_integrity must be an object")
    else:
        missing = sorted(_LOSS_COUNTERS.difference(integrity))
        if missing:
            problems.append("checker report data_integrity is missing counters: " + ", ".join(missing))
        for key in _LOSS_COUNTERS:
            value = integrity.get(key)
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                problems.append(f"checker report data_integrity.{key} must be a non-negative number")
    shed = report.get("shed_overload")
    if shed is not None and (type(shed) not in (int, float) or not math.isfinite(shed)):
        problems.append("checker report shed_overload must be a finite number or null")
    for key in ("loss_budget", "shed_budget"):
        value = report.get(key)
        if type(value) is not int or value < 0:
            problems.append(f"checker report {key} must be a non-negative integer")
    for key in ("scm_restarts", "problems"):
        value = report.get(key)
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            problems.append(f"checker report {key} must be a list of strings")
    baseline = report.get("baseline")
    if not isinstance(baseline, dict):
        problems.append("checker report baseline must be an object")
    else:
        if not isinstance(baseline.get("recorded_at"), str):
            problems.append("checker report baseline.recorded_at must be a string")
        baseline_integrity = baseline.get("data_integrity")
        if not isinstance(baseline_integrity, dict) or not _LOSS_COUNTERS.issubset(baseline_integrity):
            problems.append("checker report baseline.data_integrity must contain all loss counters")
        if type(baseline.get("shed_overload")) not in (int, float):
            problems.append("checker report baseline.shed_overload must be numeric")
    for key in ("counters_absolute", "counters_delta"):
        counters = report.get(key)
        if not isinstance(counters, dict) or not _LOSS_COUNTERS.union({"shed_overload"}).issubset(counters):
            problems.append(f"checker report {key} must contain all counters")
    return problems


def _write_latch(path: pathlib.Path, start: str, reasons: list[str]) -> str | None:
    """Write the first failure with an OS-level exclusive create."""
    evidence = {
        "schema_version": 1,
        "soak_start": start,
        "first_failure_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "first_failure": {"reasons": reasons},
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(evidence, handle, indent=2)
            handle.write("\n")
    except FileExistsError:
        # Another checker won the race. Its file is the authoritative latch.
        return None
    except OSError as exc:
        return f"could not persist failure latch: {type(exc).__name__}: {exc}"
    return None


def _read_latch(path: pathlib.Path, expected_start: str) -> str | None:
    """Return a sticky failure reason, fail-closed on unreadable/wrong-window data."""
    try:
        path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"failure latch lookup failed: {type(exc).__name__}: {exc}"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"failure latch is unreadable: {type(exc).__name__}: {exc}"
    if not isinstance(value, dict) or value.get("soak_start") != expected_start:
        return "failure latch does not identify the active soak window"
    failure = value.get("first_failure")
    if not isinstance(failure, dict) or not isinstance(failure.get("reasons"), list):
        return "failure latch has an invalid first_failure record"
    return "a failure was previously latched for this soak window"


def evaluate_run(
    *,
    exit_code: int | None,
    report: dict[str, Any] | None,
    disk_free_bytes: int | None,
    disk_floor_bytes: int,
    expected_start: str,
    latch_path: pathlib.Path,
) -> dict[str, Any]:
    """Validate one check and preserve any failure for the full soak window."""
    reasons: list[str] = []
    if exit_code not in _EXPECTED_VERDICTS:
        reasons.append(f"checker returned unexpected exit code {exit_code!r}")
    elif exit_code == 3:
        reasons.append("checker reported FAIL")

    if not isinstance(report, dict):
        reasons.append("checker report is missing or is not a JSON object")
    else:
        reasons.extend(_report_schema_problems(report))
        verdict = report.get("verdict")
        expected_verdict = _EXPECTED_VERDICTS.get(exit_code) if exit_code is not None else None
        if expected_verdict is not None and verdict != expected_verdict:
            reasons.append(
                f"checker exit code {exit_code} conflicts with report verdict {verdict!r}"
            )
        if report.get("soak_start") != expected_start:
            reasons.append(
                f"report soak_start {report.get('soak_start')!r} does not match "
                f"active window {expected_start!r}"
            )
        problems = report.get("problems")
        if not isinstance(problems, list):
            reasons.append("checker report has no valid problems list")
        elif problems and exit_code in (0, 2):
            reasons.append("checker reported problems with a non-failure exit code")
        if exit_code in (0, 2):
            elapsed = report.get("elapsed_hours")
            required = report.get("required_hours")
            if (
                type(elapsed) not in (int, float)
                or type(required) not in (int, float)
                or not math.isfinite(elapsed)
                or not math.isfinite(required)
            ):
                reasons.append("checker report lacks finite numeric elapsed_hours/required_hours")
            elif elapsed < 0 or required != 24.0:
                reasons.append("checker report has invalid elapsed_hours or required_hours")
            elif exit_code == 0 and elapsed < required:
                reasons.append("PASS report elapsed_hours is shorter than required_hours")
            elif exit_code == 2 and elapsed >= required + _BOUNDARY_GRACE_HOURS:
                reasons.append(
                    "IN_PROGRESS report elapsed_hours past required_hours plus "
                    "one monitor interval (boundary grace exhausted)"
                )
            checked_at = report.get("checked_at")
            if not isinstance(checked_at, str):
                reasons.append("checker report has no valid checked_at timestamp")
            else:
                try:
                    checked = dt.datetime.fromisoformat(checked_at)
                    started = dt.datetime.fromisoformat(expected_start)
                    timestamp_elapsed = (checked - started).total_seconds() / 3600
                    if timestamp_elapsed < 0:
                        reasons.append("checker report checked_at precedes the soak start")
                    elif type(elapsed) in (int, float) and math.isfinite(elapsed):
                        if abs(elapsed - timestamp_elapsed) > 0.01:
                            reasons.append(
                                "checker report elapsed_hours conflicts with checked_at and soak_start"
                            )
                        if exit_code == 0 and timestamp_elapsed < 24.0:
                            reasons.append("PASS report checked_at is before the 24-hour boundary")
                        elif exit_code == 2 and timestamp_elapsed >= 24.0 + _BOUNDARY_GRACE_HOURS:
                            reasons.append("IN_PROGRESS report checked_at past the 24-hour boundary plus grace")
                except (TypeError, ValueError):
                    reasons.append("checker report has invalid checked_at or soak_start timestamp")

    if type(disk_free_bytes) is not int or disk_free_bytes < 0:
        reasons.append("disk free-space measurement is unavailable")
    elif disk_free_bytes < disk_floor_bytes:
        reasons.append(
            f"disk free space {disk_free_bytes} is below floor {disk_floor_bytes} bytes"
        )

    latched_reason = _read_latch(latch_path, expected_start)
    if reasons and latched_reason is None:
        latch_error = _write_latch(latch_path, expected_start, reasons)
        if latch_error:
            reasons.append(latch_error)
            latched_reason = "failure could not be safely cleared or persisted"
        else:
            latched_reason = "failure latched for this soak window"

    failed = bool(reasons or latched_reason)
    return {
        "exit_code": 1 if failed else 0,
        "failed": failed,
        "latched": latched_reason is not None,
        "soak_start": expected_start,
        "checker_exit_code": exit_code,
        "checker_verdict": report.get("verdict") if isinstance(report, dict) else None,
        "disk_free_bytes": disk_free_bytes,
        "disk_floor_bytes": disk_floor_bytes,
        "reasons": reasons,
        "latch_reason": latched_reason,
        "latch_file": str(latch_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--exit-code", default=None, help="host_soak_check process exit code")
    parser.add_argument("--report", type=pathlib.Path, required=True)
    parser.add_argument("--disk-free-bytes", default=None)
    parser.add_argument("--disk-floor-bytes", type=int, required=True)
    parser.add_argument("--expected-start", required=True)
    parser.add_argument("--latch-file", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)

    def parse_int(value: str | None) -> int | None:
        try:
            return int(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    report: dict[str, Any] | None = None
    try:
        loaded = json.loads(args.report.read_text(encoding="utf-8"))
        report = loaded if isinstance(loaded, dict) else None
    except (OSError, json.JSONDecodeError):
        pass

    result = evaluate_run(
        exit_code=parse_int(args.exit_code),
        report=report,
        disk_free_bytes=parse_int(args.disk_free_bytes),
        disk_floor_bytes=args.disk_floor_bytes,
        expected_start=args.expected_start,
        latch_path=args.latch_file,
    )
    print(json.dumps(result, indent=2))
    return int(result["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
