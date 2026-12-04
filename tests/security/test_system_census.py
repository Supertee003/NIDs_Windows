"""E2 regression for the whole-system census (CENSUS-001).

The soak gate already fails on a lost row, but it can only fail at the end of
the window and only for the six counters it knows. The census answers the
earlier questions — how fast, how much left, and is any of it unexplained — so
these tests pin the rules that make it a gate instead of a dashboard:

  * an unreadable counter is critical, never zero,
  * a counter that went backwards means a restart, so its deltas are void,
  * a drop total no `by_source` row explains is critical (the 2026-12-03 ETW
    shed was attributed; an unattributed one must not read the same),
  * budget spend, burn rate and eta are arithmetic, not impressions,
  * a warn never outranks a critical and neither is silently dropped.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "system_census", ROOT / "tools" / "system_census.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CENSUS = load_tool()
NOW = dt.datetime(2026, 12, 4, 12, 0, 0)


def zero_integrity(**over) -> dict:
    block = {
        "queue_dropped_total": 0,
        "nose_frames_rejected": 0,
        "nose_frames_dropped": 0,
        "nose_pipe_errors": 0,
        "minifilter_ring_dropped": 0,
        "minifilter_pipeline_dropped": 0,
        "loss_budget": 3500,
    }
    block.update(over)
    return block


def queue_stats(**over) -> dict:
    block = {
        "dropped_total": 0,
        "pushed_total": 1000,
        "depth": 0,
        "depth_peak": 100,
        "queue_size": 16384,
        "shed_overload": 0,
        "source_quota_shed": 0,
        "by_source": [
            {"ordinal": 1, "name": "capture_npcap", "pushed": 1000, "dropped": 0},
            {"ordinal": 2, "name": "capture_etw", "pushed": 0, "dropped": 0},
        ],
    }
    block.update(over)
    return block


def health(**over) -> dict:
    block = {
        "state": "RUNNING",
        "runtime_state": "RUNNING",
        "degraded": False,
        "pid": 11100,
        "uptime_ms": 24 * 3_600_000,
        "data_integrity": zero_integrity(),
    }
    block.update(over)
    return block


RUNNING = {name: "RUNNING" for name in CENSUS.SERVICES}


def run(**over):
    kwargs = dict(
        counters=CENSUS.observe(health(), queue_stats()),
        previous_counters=None,
        budgets={name: 0 for name in CENSUS.LOSS_COUNTERS}
        | {"queue_dropped_total": 3500, "shed_overload": 20000, "source_quota_shed": 20000},
        services=dict(RUNNING),
        health=health(),
        queue=queue_stats(),
        attribution=CENSUS.reconcile(queue_stats()),
        host={"volumes": [{"mount": "C:\\", "free_gb": 100.0}], "ram_available_gb": 8.0, "ram_total_gb": 32.0},
        process={"available": True, "rss_mb": 200.0},
        repo={"truth_verify_ok": True},
        horizon_h=24.0,
        now=NOW,
    )
    kwargs.update(over)
    return CENSUS.evaluate(**kwargs)


def codes(alerts) -> set[str]:
    return {a["code"] for a in alerts}


# ── the sample itself ─────────────────────────────────────────────────────


def test_a_clean_sample_produces_no_alert() -> None:
    alerts, ledger = run()
    assert alerts == [], alerts
    assert len(ledger) == len(CENSUS.LOSS_COUNTERS) + len(CENSUS.SHED_COUNTERS)


def test_observe_never_turns_a_missing_counter_into_zero() -> None:
    counters = CENSUS.observe({"data_integrity": {"queue_dropped_total": 5}}, {})
    assert counters["queue_dropped_total"] == 5
    assert counters["nose_frames_dropped"] is None
    assert counters["depth"] is None


def test_a_missing_counter_is_critical_not_clean() -> None:
    payload = health()
    payload["data_integrity"].pop("nose_frames_dropped")
    alerts, _ = run(counters=CENSUS.observe(payload, queue_stats()), health=payload)
    assert "COUNTER_UNAVAILABLE" in codes(alerts)
    assert any(a["severity"] == "critical" for a in alerts)


def test_a_counter_going_backwards_is_a_restart_not_a_clean_delta() -> None:
    previous = {"queue_dropped_total": 900, "_checked_at": "2026-12-04T11:00:00"}
    counters = CENSUS.observe(health(data_integrity=zero_integrity(queue_dropped_total=100)), queue_stats())
    alerts, _ = run(
        counters=counters,
        previous_counters=previous,
        attribution=CENSUS.reconcile(queue_stats()),
        health=health(data_integrity=zero_integrity(queue_dropped_total=100)),
    )
    assert "COUNTER_REGRESSION" in codes(alerts)


# ── budgets, rates, forecasts ─────────────────────────────────────────────


def test_growth_rate_is_rows_per_hour() -> None:
    rate = CENSUS.growth_rate_per_hour(
        3057, 0, dt.datetime(2026, 12, 4, 12, 0), dt.datetime(2026, 12, 4, 10, 0)
    )
    assert rate == 1528.5


def test_growth_rate_refuses_an_unusable_sample() -> None:
    assert CENSUS.growth_rate_per_hour(None, 0, NOW, NOW) is None
    assert CENSUS.growth_rate_per_hour(10, 0, NOW, NOW) is None
    assert CENSUS.growth_rate_per_hour(10, 0, NOW, None) is None


def test_projection_reports_headroom_rate_eta_and_horizon() -> None:
    row = CENSUS.project("queue_dropped_total", 3057, 3500, 100.0, 24.0)
    assert row["headroom"] == 443
    assert row["used_ratio"] == round(3057 / 3500, 4)
    assert row["eta_hours"] == 4.43
    assert row["projected_at_horizon"] == round(3057 + 100.0 * 24, 1)


def test_exhausted_budget_is_critical() -> None:
    counters = dict(CENSUS.observe(health(data_integrity=zero_integrity(queue_dropped_total=3600)), queue_stats()))
    alerts, _ = run(counters=counters)
    assert "BUDGET_EXCEEDED" in codes(alerts)


def test_high_spend_warns_even_before_the_budget_is_gone() -> None:
    counters = dict(CENSUS.observe(health(data_integrity=zero_integrity(queue_dropped_total=3000)), queue_stats()))
    alerts, _ = run(counters=counters)
    assert "BUDGET_TRENDING" in codes(alerts)
    assert all(a["severity"] != "critical" for a in alerts)


def test_a_counter_that_project_into_failure_warns_now() -> None:
    counters = dict(CENSUS.observe(health(data_integrity=zero_integrity(queue_dropped_total=1000)), queue_stats()))
    # 1000 rows in 6 h is 166.7/h: inside the 3500 budget now, but the horizon
    # projection is 5000, so the failure is already visible.
    previous = {"queue_dropped_total": 0, "_checked_at": "2026-12-04T06:00:00"}
    alerts, ledger = run(counters=counters, previous_counters=previous)
    row = next(r for r in ledger if r["name"] == "queue_dropped_total")
    assert row["rate_per_hour"] == round(1000 / 6, 3)
    assert row["projected_at_horizon"] > 3500
    assert "BUDGET_FORECAST" in codes(alerts)


# ── attribution: the check that names a silent drop ───────────────────────


def test_reconcile_accepts_a_drop_that_a_source_explains() -> None:
    queue = queue_stats(
        dropped_total=3057,
        source_quota_shed=3057,
        by_source=[
            {"name": "capture_npcap", "dropped": 0},
            {"name": "capture_etw", "dropped": 3057},
        ],
    )
    result = CENSUS.reconcile(queue)
    assert result["ok"] is True
    assert result["unattributed"] == 0
    assert result["by_source"] == {"capture_etw": 3057}


def test_reconcile_fails_closed_without_attribution() -> None:
    assert CENSUS.reconcile({"dropped_total": 10})["ok"] is False
    assert CENSUS.reconcile({"dropped_total": 10, "by_source": []})["ok"] is False
    assert CENSUS.reconcile({"by_source": [{"name": "x", "dropped": 0}]})["ok"] is False
    assert CENSUS.reconcile({"dropped_total": 10, "by_source": [{"name": "x"}]})["ok"] is False


def test_a_drop_no_source_explains_is_critical() -> None:
    queue = queue_stats(
        dropped_total=500,
        by_source=[{"name": "capture_etw", "dropped": 0}],
    )
    alerts, _ = run(
        counters=CENSUS.observe(health(), queue),
        queue=queue,
        attribution=CENSUS.reconcile(queue),
    )
    assert "ATTRIBUTION_GAP" in codes(alerts)
    assert any(a["code"] == "ATTRIBUTION_GAP" and a["severity"] == "critical" for a in alerts)


# ── capacity, host and runtime state ──────────────────────────────────────


def test_near_full_queue_peak_warns_and_a_full_one_is_critical() -> None:
    near = queue_stats(depth_peak=14500)
    alerts, _ = run(counters=CENSUS.observe(health(), near), queue=near, attribution=CENSUS.reconcile(near))
    assert "QUEUE_HEADROOM" in codes(alerts)

    full = queue_stats(depth_peak=16300)
    alerts, _ = run(counters=CENSUS.observe(health(), full), queue=full, attribution=CENSUS.reconcile(full))
    assert any(a["code"] == "QUEUE_HEADROOM" and a["severity"] == "critical" for a in alerts)


def test_a_stopped_service_and_a_degraded_daemon_are_critical() -> None:
    stopped = dict(RUNNING)
    stopped["AegisWfp"] = "STOPPED"
    alerts, _ = run(services=stopped)
    assert any(a["code"] == "SERVICE_NOT_RUNNING" and a["severity"] == "critical" for a in alerts)

    degraded = health(degraded=True, state="DEGRADED")
    alerts, _ = run(health=degraded)
    assert "DAEMON_DEGRADED" in codes(alerts)


def test_an_uptime_shorter_than_the_window_is_a_restart() -> None:
    alerts, _ = run(elapsed_h=20.0, uptime_h=4.0)
    assert "DAEMON_RESTART" in codes(alerts)


def test_low_disk_and_low_ram_warn_but_do_not_pretend_to_be_clean() -> None:
    alerts, _ = run(
        host={
            "volumes": [{"mount": "C:\\", "free_gb": 0.5}],
            "ram_available_gb": 1.0,
            "ram_total_gb": 32.0,
        }
    )
    assert any(a["code"] == "DISK_LOW" and a["severity"] == "critical" for a in alerts)
    assert "RAM_LOW" in codes(alerts)


def test_a_stale_truth_map_is_reported_as_a_warning() -> None:
    alerts, _ = run(repo={"truth_verify_ok": False, "truth_verify_exit": 1})
    assert any(a["code"] == "TRUTH_STALE" and a["severity"] == "warn" for a in alerts)


# ── verdict ───────────────────────────────────────────────────────────────


def test_verdict_precedence_and_exit_codes() -> None:
    assert CENSUS.verdict([]) == ("OK", 0)
    warn = [{"severity": "warn", "code": "X", "subject": "s", "message": "m"}]
    critical = [{"severity": "critical", "code": "Y", "subject": "s", "message": "m"}]
    assert CENSUS.verdict(warn) == ("WARN", 1)
    assert CENSUS.verdict(warn + critical) == ("CRITICAL", 3)


def test_snapshot_is_written_with_lf_endings(tmp_path: Path) -> None:
    path = tmp_path / "census-test.json"
    CENSUS.write_snapshot(path, {"checked_at": "2026-12-04T12:00:00", "verdict": "OK"})
    raw = path.read_bytes()
    assert b"\r\n" not in raw
    assert raw.endswith(b"\n")
    assert b'"verdict": "OK"' in raw
