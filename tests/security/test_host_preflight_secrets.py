"""RB-025/N-03 pins: preflight secret-provisioning WARNINGS (S3).

Unset secrets degrade the product silently today: no forensic chain key ->
legacy unkeyed chain (F-01), no brain secret -> legacy-accept UDP offers,
no rules HMAC key -> tamper check off. The preflight must NAME that
machine-readably without turning the E5 verdict into a secrets gate, and
must never print a secret value into facts, checks, or the report.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

BRAIN_SENTINEL = "BRAIN-SECRET-SENTINEL-DO-NOT-PRINT"
RULES_SENTINEL = "RULES-SECRET-SENTINEL-DO-NOT-PRINT"
KEY_SENTINEL = "ab" * 32  # 64 hex chars; must never appear in any output


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "host_preflight_secrets", ROOT / "tools" / "host_preflight.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def by_id(checks: list[dict]) -> dict[str, dict]:
    return {c["id"]: c for c in checks}


def test_missing_secrets_warn_without_failing_the_verdict() -> None:
    tool = load_tool()
    secrets = {
        "forensic_chain_key": {"present": False, "valid_format": False},
        "env": {
            "AEGIS_BRAIN_SECRET": {"process": False, "machine": False, "user": False},
            "AEGIS_RULES_HMAC_KEY": {"process": False, "machine": False, "user": False},
        },
    }
    checks = tool.evaluate({"secrets": secrets}, loss_budget=3500)
    found = by_id(checks)
    for cid in ("secret_forensic_chain_key", "secret_brain_hmac", "secret_rules_hmac"):
        assert found[cid]["ok"] is False
        assert found[cid].get("level") == "warn"
    verdict, failed, warnings = tool.verdict_for(checks)
    assert {c["id"] for c in warnings} >= {
        "secret_forensic_chain_key", "secret_brain_hmac", "secret_rules_hmac"
    }
    assert not any(c["id"].startswith("secret_") for c in failed)


def test_all_secrets_present_clears_the_warnings() -> None:
    tool = load_tool()
    secrets = {
        "forensic_chain_key": {"present": True, "valid_format": True},
        "env": {
            "AEGIS_BRAIN_SECRET": {"process": False, "machine": True, "user": True},
            "AEGIS_RULES_HMAC_KEY": {"process": True, "machine": False, "user": False},
        },
    }
    found = by_id(tool.evaluate({"secrets": secrets}, loss_budget=3500))
    for cid in ("secret_forensic_chain_key", "secret_brain_hmac", "secret_rules_hmac"):
        assert found[cid]["ok"] is True


def test_evaluate_without_secrets_facts_stays_backward_compatible() -> None:
    tool = load_tool()
    found = by_id(tool.evaluate({}, loss_budget=3500))
    assert not any(cid.startswith("secret_") for cid in found)


def test_secret_facts_never_leak_values(tmp_path: Path) -> None:
    tool = load_tool()
    facts = tool.secret_facts(
        str(tmp_path),
        environ={"AEGIS_BRAIN_SECRET": BRAIN_SENTINEL},
        machine_env={"AEGIS_RULES_HMAC_KEY": RULES_SENTINEL},
        user_env={},
    )
    blob = json.dumps(facts)
    assert BRAIN_SENTINEL not in blob
    assert RULES_SENTINEL not in blob
    assert facts["env"]["AEGIS_BRAIN_SECRET"] == {
        "process": True, "machine": False, "user": False,
    }
    assert facts["env"]["AEGIS_RULES_HMAC_KEY"]["machine"] is True


def test_forensic_key_format_detection(tmp_path: Path) -> None:
    tool = load_tool()
    cfg = tmp_path / "configs"
    cfg.mkdir(parents=True)
    empty = {"environ": {}, "machine_env": {}, "user_env": {}}

    facts = tool.secret_facts(str(tmp_path), **empty)
    assert facts["forensic_chain_key"] == {"present": False, "valid_format": False}

    (cfg / "forensic_chain.key").write_text(KEY_SENTINEL + "\n", encoding="ascii")
    facts = tool.secret_facts(str(tmp_path), **empty)
    assert facts["forensic_chain_key"] == {"present": True, "valid_format": True}
    assert KEY_SENTINEL not in json.dumps(facts)

    (cfg / "forensic_chain.key").write_text(KEY_SENTINEL.upper(), encoding="ascii")
    assert tool.secret_facts(str(tmp_path), **empty)["forensic_chain_key"]["valid_format"]

    (cfg / "forensic_chain.key").write_text("ab" * 31, encoding="ascii")  # 62 chars
    facts = tool.secret_facts(str(tmp_path), **empty)
    assert facts["forensic_chain_key"] == {"present": True, "valid_format": False}

    (cfg / "forensic_chain.key").write_text("g" + "ab" * 31 + "c", encoding="ascii")  # 64, non-hex
    facts = tool.secret_facts(str(tmp_path), **empty)
    assert facts["forensic_chain_key"]["valid_format"] is False


def test_policies_loaded_zero_warns_and_positive_passes() -> None:
    """S7/N-06: an empty policy set (missing policies.json at daemon start)
    runs on with rules-only detection; preflight must name it as a warning,
    and daemons that do not report the field stay backward compatible."""
    tool = load_tool()
    base_health = {
        "state": "RUNNING",
        "degraded": False,
        "data_integrity": {"loss_budget": 3500, "minifilter_ring_dropped": 0},
        "data_plane": {"nose_connected": True, "nose_interface_loopback": False},
        "subsystems": {"go": {"pid": 4321}},
    }
    zero = tool.evaluate(
        {"health": dict(base_health, policies_loaded=0)}, loss_budget=3500
    )
    found = by_id(zero)
    assert found["policies_loaded_nonzero"]["ok"] is False
    assert found["policies_loaded_nonzero"].get("level") == "warn"
    _verdict, failed, warnings = tool.verdict_for(zero)
    assert "policies_loaded_nonzero" in {c["id"] for c in warnings}
    assert "policies_loaded_nonzero" not in {c["id"] for c in failed}

    positive = tool.evaluate(
        {"health": dict(base_health, policies_loaded=3)}, loss_budget=3500
    )
    assert by_id(positive)["policies_loaded_nonzero"]["ok"] is True

    absent = tool.evaluate({"health": dict(base_health)}, loss_budget=3500)
    assert "policies_loaded_nonzero" not in by_id(absent)


def test_verdict_for_warn_level_never_fails() -> None:
    tool = load_tool()
    checks = [
        {"id": "a_pass", "ok": True, "detail": ""},
        {"id": "b_warn", "ok": False, "detail": "", "level": "warn"},
    ]
    verdict, failed, warnings = tool.verdict_for(checks)
    assert verdict == "PASS" and failed == [] and len(warnings) == 1
    checks.append({"id": "c_fail", "ok": False, "detail": ""})
    verdict, failed, _ = tool.verdict_for(checks)
    assert verdict == "FAIL" and [c["id"] for c in failed] == ["c_fail"]
