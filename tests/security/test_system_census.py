"""E2 regression for the registry-driven census (CENSUS-001 / CENSUS-002).

The soak gate already fails on a lost row, but it can only fail at the end of
the window and only for the six counters it knows. The census answers the
earlier questions — how fast, how much left, is any of it unexplained, and is
anything we rely on actually being watched — so these tests pin the rules that
make it a gate instead of a dashboard:

  * an unreadable counter is critical, never zero,
  * a counter that went backwards means a restart, so its deltas are void,
  * a drop total no `by_source` row explains is critical (the 2026-12-03 ETW
    shed was attributed; an unattributed one must not read the same),
  * the registry decides what runs: a disabled check stays silent, a retuned
    budget takes effect, a typo is refused instead of quietly skipping a check,
  * the panel renders the same verdict the CLI exits with, with escaped text.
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
REGISTRY, _ = CENSUS.validate_registry(CENSUS.default_registry())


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


RUNNING = {name: "RUNNING" for name in CENSUS.LOSS_COUNTERS[:0]} or {
    "AegisNids": "RUNNING",
    "AegisAggregator": "RUNNING",
    "AegisWfp": "RUNNING",
    "AegisMinifilter": "RUNNING",
}


def run(registry: dict | None = None, **over):
    kwargs = dict(
        registry=registry or REGISTRY,
        counters=CENSUS.observe(health(), queue_stats()),
        services=dict(RUNNING),
        health=health(),
        queue=queue_stats(),
        attribution=CENSUS.reconcile(queue_stats()),
        host={
            "volumes": [{"mount": "C:\\", "free_gb": 100.0}],
            "ram_available_gb": 8.0,
            "ram_total_gb": 32.0,
        },
        process={"available": True, "rss_mb": 200.0},
        repo={"truth_verify_ok": True},
        storage=[],
        previous_counters=None,
        horizon_h=24.0,
        now=NOW,
    )
    kwargs.update(over)
    return CENSUS.evaluate(**kwargs)


def codes(alerts) -> set[str]:
    return {a["code"] for a in alerts}


def registry_with(**changes) -> dict:
    """Default registry with per-check overrides, keyed by check id."""
    data = CENSUS.default_registry()
    for check in data["checks"]:
        if check["id"] in changes:
            check.update(changes[check["id"]])
    registry, problems = CENSUS.validate_registry(data)
    assert not problems, problems
    return registry


# ── the sample itself ─────────────────────────────────────────────────────


def test_a_clean_sample_produces_no_alert() -> None:
    alerts, ledger = run()
    assert alerts == [], alerts
    assert len(ledger) == 8  # six loss counters + two shed counters


def test_observe_never_turns_a_missing_counter_into_zero() -> None:
    counters = CENSUS.observe({"data_integrity": {"queue_dropped_total": 5}}, {})
    assert counters["queue_dropped_total"] == 5
    assert counters.get("nose_frames_dropped") is None
    assert counters.get("depth") is None


def test_a_missing_counter_is_critical_not_clean() -> None:
    payload = health()
    payload["data_integrity"].pop("nose_frames_dropped")
    alerts, _ = run(counters=CENSUS.observe(payload, queue_stats()), health=payload)
    assert "COUNTER_UNAVAILABLE" in codes(alerts)
    assert any(a["severity"] == "critical" for a in alerts)


def test_a_counter_going_backwards_is_a_restart_not_a_clean_delta() -> None:
    payload = health(data_integrity=zero_integrity(queue_dropped_total=100))
    previous = {"queue_dropped_total": 900, "_checked_at": "2026-12-04T11:00:00"}
    alerts, _ = run(
        counters=CENSUS.observe(payload, queue_stats()),
        health=payload,
        previous_counters=previous,
    )
    assert "COUNTER_REGRESSION" in codes(alerts)


# ── the registry decides what runs ────────────────────────────────────────


def test_an_unknown_kind_is_refused_not_silently_skipped() -> None:
    data = CENSUS.default_registry()
    data["checks"][0]["kind"] = "counterr"
    registry, problems = CENSUS.validate_registry(data)
    assert registry is None
    assert any("unknown kind" in problem for problem in problems)


def test_a_duplicate_id_is_refused() -> None:
    data = CENSUS.default_registry()
    data["checks"].append(dict(data["checks"][0]))
    registry, problems = CENSUS.validate_registry(data)
    assert registry is None
    assert any("duplicate id" in problem for problem in problems)


def test_a_counter_check_needs_a_budget_and_a_known_source() -> None:
    data = CENSUS.default_registry()
    for check in data["checks"]:
        if check["id"] == "queue_dropped_total":
            check.pop("budget")
            check["source"] = "somewhere"
    registry, problems = CENSUS.validate_registry(data)
    assert registry is None
    assert any("budget" in problem for problem in problems)
    assert any("source" in problem for problem in problems)


def test_a_disabled_check_stays_silent() -> None:
    registry = registry_with(queue_dropped_total={"enabled": False})
    payload = health(data_integrity=zero_integrity(queue_dropped_total=9999))
    alerts, ledger = run(
        registry=registry,
        counters=CENSUS.observe(payload, queue_stats()),
        health=payload,
    )
    assert "BUDGET_EXCEEDED" not in codes(alerts)
    assert all(row["name"] != "queue_dropped_total" for row in ledger)


def test_a_retuned_budget_takes_effect_without_a_code_change() -> None:
    registry = registry_with(queue_dropped_total={"budget": 100})
    payload = health(data_integrity=zero_integrity(queue_dropped_total=3057))
    alerts, _ = run(
        registry=registry,
        counters=CENSUS.observe(payload, queue_stats()),
        health=payload,
    )
    assert "BUDGET_EXCEEDED" in codes(alerts)
    assert any("100" in a["message"] for a in alerts if a["code"] == "BUDGET_EXCEEDED")


def test_a_cli_budget_override_beats_the_registry() -> None:
    payload = health(data_integrity=zero_integrity(queue_dropped_total=500))
    alerts, ledger = run(
        counters=CENSUS.observe(payload, queue_stats()),
        health=payload,
        budget_overrides={"queue_dropped_total": 400},
    )
    assert "BUDGET_EXCEEDED" in codes(alerts)
    row = next(r for r in ledger if r["name"] == "queue_dropped_total")
    assert row["budget"] == 400


def test_a_new_service_can_be_watched_by_editing_the_registry() -> None:
    registry = registry_with(services={"expect": ["AegisNids", "AegisNewSensor"]})
    alerts, _ = run(registry=registry, services={"AegisNids": "RUNNING"})
    assert any(
        a["code"] == "SERVICE_NOT_RUNNING" and a["subject"] == "AegisNewSensor"
        for a in alerts
    )


def test_a_watched_path_warns_when_it_grows_past_its_threshold() -> None:
    alerts, _ = run(
        storage=[
            {
                "path": str(ROOT / "logs"),
                "exists": True,
                "files": 10,
                "mb": 9000.0,
            }
        ]
    )
    assert "STORAGE_LARGE" in codes(alerts)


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
    payload = health(data_integrity=zero_integrity(queue_dropped_total=3600))
    alerts, _ = run(counters=CENSUS.observe(payload, queue_stats()), health=payload)
    assert "BUDGET_EXCEEDED" in codes(alerts)


def test_high_spend_warns_even_before_the_budget_is_gone() -> None:
    payload = health(data_integrity=zero_integrity(queue_dropped_total=3000))
    alerts, _ = run(counters=CENSUS.observe(payload, queue_stats()), health=payload)
    assert "BUDGET_TRENDING" in codes(alerts)
    assert all(a["severity"] != "critical" for a in alerts)


def test_a_counter_that_projects_into_failure_warns_now() -> None:
    payload = health(data_integrity=zero_integrity(queue_dropped_total=1000))
    # 1000 rows in 6 h is 166.7/h: inside the 3500 budget now, but the horizon
    # projection is 5000, so the failure is already visible.
    previous = {"queue_dropped_total": 0, "_checked_at": "2026-12-04T06:00:00"}
    alerts, ledger = run(
        counters=CENSUS.observe(payload, queue_stats()),
        health=payload,
        previous_counters=previous,
    )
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
    queue = queue_stats(dropped_total=500, by_source=[{"name": "capture_etw", "dropped": 0}])
    alerts, _ = run(
        counters=CENSUS.observe(health(), queue),
        queue=queue,
        attribution=CENSUS.reconcile(queue),
    )
    assert any(a["code"] == "ATTRIBUTION_GAP" and a["severity"] == "critical" for a in alerts)


# ── capacity, host and runtime state ──────────────────────────────────────


def test_near_full_queue_peak_warns_and_a_full_one_is_critical() -> None:
    near = queue_stats(depth_peak=14500)
    alerts, _ = run(
        counters=CENSUS.observe(health(), near),
        queue=near,
        attribution=CENSUS.reconcile(near),
    )
    assert any(a["code"] == "QUEUE_HEADROOM" and a["severity"] == "warn" for a in alerts)

    full = queue_stats(depth_peak=16300)
    alerts, _ = run(
        counters=CENSUS.observe(health(), full),
        queue=full,
        attribution=CENSUS.reconcile(full),
    )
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


# ── verdict and the panel ─────────────────────────────────────────────────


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


def snapshot_for_html(**over) -> dict:
    alerts, ledger = run(**over)
    label, code = CENSUS.verdict(alerts)
    return {
        "checked_at": "2026-12-04T12:00:00",
        "verdict": label,
        "exit_code": code,
        "elapsed_hours": 18.9,
        "horizon_hours": 24.0,
        "counters": CENSUS.observe(health(), queue_stats()),
        "ledger": ledger,
        "alerts": alerts,
        "services": dict(RUNNING),
        "start_modes": {name: "DEMAND_START" for name in RUNNING},
        "daemon": {"state": "RUNNING", "health_state": "RUNNING", "uptime_hours": 18.9, "pid": 11100},
        "queue": {"depth": 0, "depth_peak": 7170, "queue_size": 16384, "pushed_total": 9, "by_source": []},
        "host": {"ram_available_gb": 6.2, "ram_total_gb": 15.8, "volumes": [{"mount": "C:\\", "free_gb": 58.0}]},
        "process": {"rss_mb": 136.0, "threads": 40},
        "storage": [{"path": str(ROOT / "logs"), "files": 2238, "mb": 217.2}],
        "repo": {"head": "c150cd7" * 5, "source_commit": "a3acb97" * 5, "dirty_paths": [], "truth_verify_ok": True},
        "board": {"release": {"shippable": False, "open": ["soak_24h"]}, "evidence_entries": 316},
        "registry": {"source": "admin-evidence/census/registry.json", "checks": REGISTRY["checks"]},
        "limitations": ["read-only sample"],
    }


def test_the_panel_shows_the_same_verdict_the_cli_exits_with() -> None:
    page = CENSUS.render_html(snapshot_for_html())
    assert "CENSUS" not in page  # the panel has its own header, not the CLI banner
    assert 'class="badge OK"' in page
    assert "no alert" in page


def test_the_panel_names_an_alert_and_escapes_it() -> None:
    payload = health(data_integrity=zero_integrity(queue_dropped_total=99999))
    page = CENSUS.render_html(
        snapshot_for_html(counters=CENSUS.observe(payload, queue_stats()), health=payload)
    )
    assert 'class="badge CRITICAL"' in page
    assert "BUDGET_EXCEEDED" in page
    escaped = CENSUS.render_html(
        {
            **snapshot_for_html(),
            "alerts": [
                {
                    "severity": "warn",
                    "code": "X",
                    "subject": "<script>alert(1)</script>",
                    "message": "a & b",
                }
            ],
        }
    )
    assert "<script>alert(1)</script>" not in escaped
    assert "&lt;script&gt;" in escaped


def test_the_panel_shows_the_registry_so_an_operator_can_see_what_runs() -> None:
    page = CENSUS.render_html(snapshot_for_html())
    for check in ("queue_dropped_total", "attribution", "services", "storage"):
        assert check in page
    assert "admin-evidence/census/registry.json" in page


def test_the_panel_draws_a_trend_only_when_two_samples_exist() -> None:
    snapshot = snapshot_for_html()
    one = CENSUS.render_html(snapshot, [snapshot])
    assert "trend needs two samples" in one
    earlier = {**snapshot, "checked_at": "2026-12-04T11:00:00"}
    earlier["counters"] = {**snapshot["counters"], "queue_dropped_total": 0}
    two = CENSUS.render_html(snapshot, [earlier, snapshot])
    assert "<polyline" in two


# ── real time + forecast ──────────────────────────────────────────────────


def sample(counter_value: int, at: str) -> dict:
    return {"checked_at": at, "counters": {"queue_dropped_total": counter_value}}


def test_burst_series_reads_the_deltas_between_samples() -> None:
    history = [
        sample(0, "2026-12-04T10:00:00"),
        sample(0, "2026-12-04T10:15:00"),
        sample(3057, "2026-12-04T10:30:00"),
        sample(3057, "2026-12-04T10:45:00"),
    ]
    series = CENSUS.burst_series(history, "queue_dropped_total")
    assert [delta for _, delta in series] == [0.0, 3057.0, 0.0]
    assert CENSUS.burst_series(None, "queue_dropped_total") == []
    assert CENSUS.burst_series([{"checked_at": "x"}], "queue_dropped_total") == []


def test_forecast_says_pass_when_flat_and_a_repeat_burst_still_fits() -> None:
    flat = [sample(100, "2026-12-04T11:00:00"), sample(100, "2026-12-04T11:30:00")]
    result = CENSUS.forecast(
        "queue_dropped_total",
        current=100,
        budget=3500,
        history=flat,
        now=NOW,
        window_end=NOW + dt.timedelta(hours=4.6),
        baseline=0,
    )
    assert result["rate_recent_per_hour"] == 0.0
    assert result["headroom"] == 3400
    assert result["window_drop"] == 100
    assert result["expectation"] == "PASS_EXPECTED"
    assert result["remaining_hours"] == 4.6


def test_forecast_flags_a_repeat_of_the_burst_this_window_already_had() -> None:
    """The live 2026-12-03 window: 3057 spent, 3500 budget, 4.6 h left, flat.

    A mean rate says "safe", and it would be wrong: the only observed burst was
    larger than the headroom, so one repeat fails the window. That is the
    answer an operator needs, so it is pinned.
    """
    flat = [sample(3057, "2026-12-04T11:00:00"), sample(3057, "2026-12-04T11:30:00")]
    result = CENSUS.forecast(
        "queue_dropped_total",
        current=3057,
        budget=3500,
        history=flat,
        now=NOW,
        window_end=NOW + dt.timedelta(hours=4.6),
        baseline=0,
    )
    assert result["expectation"] == "FRAGILE"
    assert result["burst_reference"] == 3057
    assert result["headroom_in_bursts"] == round(443 / 3057, 2)
    assert "exceed the budget" in result["text"]


def test_forecast_fails_when_the_rate_outruns_the_window() -> None:
    burning = [sample(1000, "2026-12-04T11:00:00"), sample(2500, "2026-12-04T11:30:00")]
    result = CENSUS.forecast(
        "queue_dropped_total",
        current=2500,
        budget=3500,
        history=burning,
        now=NOW,
        window_end=NOW + dt.timedelta(hours=4.0),
        baseline=1000,
    )
    assert result["rate_recent_per_hour"] == 1500.0
    assert result["eta_hours"] == round(1000 / 1500, 2)
    assert result["expectation"] == "FAIL_EXPECTED"


def test_forecast_refuses_to_guess_without_a_window_end() -> None:
    result = CENSUS.forecast(
        "queue_dropped_total",
        current=10,
        budget=3500,
        history=[],
        now=NOW,
        window_end=None,
    )
    assert result["expectation"] == "UNKNOWN"
    assert result["remaining_hours"] is None


def test_forecast_reports_a_counter_that_is_already_over() -> None:
    result = CENSUS.forecast(
        "queue_dropped_total",
        current=4000,
        budget=3500,
        history=[],
        now=NOW,
        window_end=NOW + dt.timedelta(hours=1),
    )
    assert result["expectation"] == "FAILED"
    assert result["headroom"] == -500


def test_the_panel_reloads_itself_when_a_refresh_is_asked_for() -> None:
    snapshot = snapshot_for_html()
    assert "http-equiv=\"refresh\"" not in CENSUS.render_html(snapshot)
    live = CENSUS.render_html(snapshot, [snapshot], refresh_seconds=15)
    assert '<meta http-equiv="refresh" content="15">' in live


def test_watch_flags_are_removed_before_the_cycle_sees_them() -> None:
    watch, interval, rest = CENSUS._split_watch_args(
        ["--watch", "--interval", "30", "--html", "--since", "2026-12-03T20:17:17"]
    )
    assert watch is True
    assert interval == 30.0
    assert rest == ["--html", "--since", "2026-12-03T20:17:17"]

    watch, interval, rest = CENSUS._split_watch_args(["--html"])
    assert watch is False
    assert interval == 15.0
    assert rest == ["--html"]

    watch, interval, _ = CENSUS._split_watch_args(["--watch", "--interval=5"])
    assert watch is True and interval == 5.0
