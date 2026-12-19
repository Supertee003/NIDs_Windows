"""P7/P8 verification/release truth pins (V&R-01..V&R-08).

Records-only E1/E2 guards. They stop a second build-source boundary, a
declared-only or out-of-order 24 h soak, stale component provenance, advisory
CI jobs labelled CANONICAL, superseded build-source labels, and a waiver being
reported as a green release from returning to current truth.
"""
from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def test_release_freshness_uses_the_canonical_truth_boundary() -> None:
    final_audit = _load("final_audit_vr", "tools/final_audit.py")
    truth = _load("truth_vr", "tools/truth.py")
    assert final_audit.RUNTIME_PATHS == truth.SOURCE_PATHS
    assert "ts_policy" not in final_audit.RUNTIME_PATHS
    assert "configs" in final_audit.RUNTIME_PATHS
    assert "scripts/wdk_build_production.ps1" in final_audit.RUNTIME_PATHS


def test_soak_gate_requires_observed_elapsed_hours() -> None:
    final_audit = _load("final_audit_soak_vr", "tools/final_audit.py")
    base = {
        "path": "admin-evidence/x/soak-24h.json",
        "verdict": "PASS",
        "required_hours": 24.0,
        "problems": [],
        "soak_start": "2026-11-20T00:00:00",
        "checked_at": "2026-11-22T00:00:00",
        "stale": False,
    }
    short = final_audit.evaluate_soak([{**base, "elapsed_hours": 0.1}])
    assert short["ok"] is False
    assert "observed elapsed_hours" in short["detail"]
    assert "0.1/24.0 h" in short["detail"]

    missing = final_audit.evaluate_soak([base])
    assert missing["ok"] is False
    assert "observed elapsed_hours" in missing["detail"]

    valid = final_audit.evaluate_soak([{**base, "elapsed_hours": 24.4}])
    assert valid["ok"] is True


def test_soak_gate_requires_ordered_timestamps() -> None:
    final_audit = _load("final_audit_soak_times_vr", "tools/final_audit.py")
    base = {
        "path": "admin-evidence/x/soak-24h.json",
        "verdict": "PASS",
        "required_hours": 24.0,
        "elapsed_hours": 24.4,
        "problems": [],
        "soak_start": "2026-11-20T00:00:00",
        "checked_at": "2026-11-22T00:00:00",
        "stale": False,
    }
    assert final_audit.evaluate_soak([base])["ok"] is True

    missing_start = final_audit.evaluate_soak([{k: v for k, v in base.items()
                                               if k != "soak_start"}])
    assert missing_start["ok"] is False
    assert "soak_start/checked_at are missing" in missing_start["detail"]

    reversed_times = final_audit.evaluate_soak([{**base,
        "soak_start": "2026-11-23T00:00:00", "checked_at": "2026-11-22T00:00:00"}])
    assert reversed_times["ok"] is False
    assert "or out of order" in reversed_times["detail"]


def test_collect_release_facts_carries_soak_start(tmp_path: Path) -> None:
    final_audit = _load("final_audit_soak_facts_vr", "tools/final_audit.py")
    directory = tmp_path / "admin-evidence" / "x"
    directory.mkdir(parents=True)
    (directory / "soak-24h.json").write_text(json.dumps({
        "verdict": "PASS",
        "required_hours": 24.0,
        "elapsed_hours": 24.4,
        "problems": [],
        "soak_start": "2026-11-20T00:00:00",
        "checked_at": "2026-11-22T00:00:00",
    }), encoding="utf-8")

    facts = final_audit.collect_release_facts(tmp_path)
    assert len(facts["soaks"]) == 1
    assert facts["soaks"][0]["soak_start"] == "2026-11-20T00:00:00"
    # The fake repo has no git history, so staleness must stay unknown and the
    # gate must fail closed; only the timestamp carry is under test here.
    assert facts["soaks"][0]["stale"] is None
    assert final_audit.evaluate_soak(facts["soaks"])["ok"] is False


def test_collect_release_facts_reads_checker_samples_and_latch(tmp_path: Path) -> None:
    final_audit = _load("final_audit_soak_checks_vr", "tools/final_audit.py")
    directory = tmp_path / "admin-evidence" / "window"
    directory.mkdir(parents=True)
    start = "2026-12-17T14:59:17"
    (directory / "soak-first-pass.json").write_text(json.dumps({
        "verdict": "IN_PROGRESS", "soak_start": start,
        "checked_at": "2026-12-17T14:59:17", "elapsed_hours": 0.0,
        "required_hours": 24.0, "problems": [],
    }), encoding="utf-8")
    (directory / "check-20261219-125902.json").write_text(json.dumps({
        "verdict": "FAIL", "soak_start": start,
        "checked_at": "2026-12-19T12:59:02", "elapsed_hours": 46.0,
        "required_hours": 24.0,
        "problems": ["minifilter_ring_dropped grew by 5961"],
    }), encoding="utf-8")
    (directory / "failure-latch.json").write_text(json.dumps({
        "schema_version": 1, "soak_start": start,
        "first_failure_at": "2026-12-18T14:59:05+07:00",
        "first_failure": {"reasons": ["window latched failure"]},
    }), encoding="utf-8")

    facts = final_audit.collect_release_facts(tmp_path)
    paths = {a["path"].replace("\\", "/") for a in facts["soaks"]}
    assert "admin-evidence/window/check-20261219-125902.json" in paths
    latest = max(facts["soaks"], key=lambda a: a["checked_at"])
    assert latest["verdict"] == "FAIL"
    assert latest["checked_at"] == "2026-12-19T12:59:02"

    latches = facts["soak_latches"]
    assert len(latches) == 1
    assert latches[0]["soak_start"] == start
    assert latches[0]["reasons"] == ["window latched failure"]

    latched = final_audit.evaluate_soak(facts["soaks"], latches)
    assert latched["ok"] is False
    assert "FAILED" in latched["detail"]
    assert "failure-latch.json" in latched["detail"]
    assert "window latched failure" in latched["detail"]
    assert "check-20261219-125902.json" in latched["detail"]
    assert "0.0/24.0" not in latched["detail"]

    unlatched = final_audit.evaluate_soak(facts["soaks"], [])
    assert unlatched["ok"] is False
    assert "check-20261219-125902.json is FAIL at 46.0/24.0 h" in unlatched["detail"]
    assert "minifilter_ring_dropped grew by 5961" in unlatched["detail"]


def test_latched_failure_is_sticky_and_fails_closed() -> None:
    final_audit = _load("final_audit_soak_latch_vr", "tools/final_audit.py")
    start = "2026-12-17T14:59:17"
    passing = [{
        "path": "admin-evidence/window/check-20261220-150000.json",
        "verdict": "PASS",
        "required_hours": 24.0,
        "elapsed_hours": 24.4,
        "problems": [],
        "soak_start": start,
        "checked_at": "2026-12-20T15:00:00",
        "stale": False,
    }]
    assert final_audit.evaluate_soak(passing)["ok"] is True

    latch = {
        "path": "admin-evidence/window/failure-latch.json",
        "soak_start": start,
        "first_failure_at": "2026-12-19T12:59:02",
        "reasons": ["daemon DEGRADED"],
        "unreadable": False,
    }
    failed = final_audit.evaluate_soak(passing, [latch])
    assert failed["ok"] is False
    assert "failure latch" in failed["detail"]
    assert "daemon DEGRADED" in failed["detail"]

    old_window = {**latch, "soak_start": "2026-11-01T00:00:00"}
    assert final_audit.evaluate_soak(passing, [old_window])["ok"] is True

    unreadable = {"path": "admin-evidence/window/failure-latch.json", "unreadable": True}
    broken = final_audit.evaluate_soak(passing, [unreadable])
    assert broken["ok"] is False
    assert "is unreadable" in broken["detail"]

    no_identity = {**latch, "soak_start": None}
    orphan = final_audit.evaluate_soak(passing, [no_identity])
    assert orphan["ok"] is False
    assert "failure latch" in orphan["detail"]


def test_build_manifest_component_commits_match_source_commit() -> None:
    manifest = json.loads(_read("build_manifest.json"))
    source = manifest["source_commit"]
    current = json.loads(_read("SYSTEM_MAP.json"))["head_sha"]
    assert source == current[:7]
    assert manifest["components"], "expected component provenance"
    for component in manifest["components"]:
        assert component["commit"] == source, component["id"]

    ts = next(c for c in manifest["components"] if c["id"] == "ts-policy")
    assert ts["required"] is False
    assert ts["classification"] == "SUPPORT"
    assert "no runtime artifact" in ts["note"]


def test_refresh_restamps_component_commits(tmp_path, monkeypatch) -> None:
    mod = _load("release_engineering_vr", "tools/release_engineering.py")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    manifest_path = tmp_path / "build_manifest.json"
    monkeypatch.setattr(mod, "MANIFEST_PATH", manifest_path)
    manifest_path.write_text(json.dumps({
        "source_commit": "old123",
        "components": [{"id": "core", "commit": "old123"}],
        "artifacts": [],
    }), encoding="utf-8")

    assert mod.refresh_digests("new456") == 0
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert doc["source_commit"] == "new456"
    assert doc["components"][0]["commit"] == "new456"


def test_refresh_docstring_no_longer_describes_removed_collector_rules() -> None:
    text = _read("tools/release_engineering.py")
    assert "HISTORICAL (V&R-04)" in text
    assert "lists the non-existent" not in text
    assert "picks up gitignored Cython" not in text


def test_truth_rebuild_restamps_all_build_manifest_component_sources() -> None:
    rebuild = _load("rebuild_truth_vr", "tools/rebuild_truth.py")
    manifest = {
        "source_commit": "old1234",
        "components": [
            {"id": "core", "commit": "a03cc3f"},
            {"id": "pep", "commit": "old1234"},
        ],
    }
    assert rebuild.stamp_component_commits(manifest, "f42a536") is True
    assert [row["commit"] for row in manifest["components"]] == ["f42a536", "f42a536"]
    assert rebuild.stamp_component_commits(manifest, "f42a536") is False


def test_advisory_ci_jobs_are_not_canonical_gates() -> None:
    coverage = json.loads(_read("ci_coverage.json"))
    by_id = {p["id"]: p for p in coverage["projects"]}
    ts = by_id["ts-policy"]
    scan = by_id["security-scan"]
    assert ts["required"] is False and ts["classification"] == "SUPPORT"
    assert "advisory" in ts["note"].lower()
    assert scan["required"] is False and scan["classification"] == "SUPPORT"
    assert "exit-code 0" in scan["note"]
    assert "triage SLA" in scan["note"]


def test_current_security_docs_carry_the_current_build_source() -> None:
    for rel in (
        "SECURITY.md",
        "docs/STRUCTURE.md",
        "docs/SECURITY_THREAT_MODEL.md",
        "docs/architecture/SECURITY_BOUNDARIES.md",
    ):
        text = _read(rel)
        assert "ab0fa17" not in text, rel
        assert "a26c573" in text, rel


def test_release_status_separates_repository_source_from_active_soak_artifact() -> None:
    truth = _load("truth_current_status", "tools/truth.py")
    status = json.loads(_read("release/release-status.json"))
    repo_source = truth.git_source()
    assert status["current_build_source"] == repo_source
    # The armed window used to measure a different bundle (a03cc3f). Since
    # 2026-12-09 it measures the installed 0954086 bundle, so the deployed
    # source equals the repository source; the separation this test guards is
    # that both fields are named explicitly and stay valid digests, never that
    # they must differ.
    armed = status["active_soak_candidate_source"]
    assert re.fullmatch(r"[0-9a-f]{40}", armed or ""), armed
    repo = status["repository_worktree_disposition"]
    assert repo["build_source"] == repo_source
    assert repo["release"] == "NOT_SHIPPABLE"
    # Coherent-state pin (see release-status.json repository_worktree_disposition):
    # at the branch source the owner-signed tree predates this runtime, so
    # the signature gate is OPEN until a fresh tree is signed over the new
    # runtime; the live soak window failed and is latched FAILED (sticky in
    # admin-evidence/e5-soak-20261217-postboot/failure-latch.json). Re-pin these
    # values only together with a final_audit run that recomputes them at the
    # then-current source.
    assert repo["release_signature"] == "OPEN"
    assert repo["soak_24h"] == "FAILED"
    assert repo["current_head_windows_e5"] == "NOT_PROVEN"

    scope = _read("docs/SCOPE.md")
    assert repo_source in scope
    assert status["active_soak_candidate_source"] in scope
