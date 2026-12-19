"""W3-05/W3-06/W3-07: honest aegisctl snapshot and control-query outcomes.

Pins the post-review contracts:
  - daemon refusal (rc 3, refused envelope's code/state/reason/audit_id) is
    distinct from an unreachable daemon (rc 4, JSON reason daemon_unreachable);
  - an authority verifier exception is CHECK_ERROR, never VIOLATED or HELD,
    and the snapshot stays fail-closed;
  - a components probe exception is components=null with components_error,
    never an empty list that looks like a successful empty answer.

Read-only: imports the CLI module by path, stubs the control calls in-process,
writes nothing to the tree, contacts no daemon.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"


def _load_cli():
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    spec = importlib.util.spec_from_file_location(
        "aegisctl_snapshot_contract_under_test", TOOLS_DIR / "aegisctl.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["aegisctl_snapshot_contract_under_test"] = module
    spec.loader.exec_module(module)
    return module


cli = _load_cli()


def _run_control_query(monkeypatch, refusal):
    monkeypatch.setattr(cli, "CONTROL_API_AVAILABLE", True)
    monkeypatch.setattr(cli, "query_control", lambda *a, **k: None)
    monkeypatch.setattr(cli, "last_control_response", lambda command=None: refusal)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli._print_control_query("metrics.snapshot")
    return rc, json.loads(buf.getvalue())


def test_control_query_refusal_keeps_rc3_with_refusal_envelope(monkeypatch):
    refusal = {
        "ok": False,
        "code": "AUTH_DENIED",
        "state": "DENIED",
        "audit_id": 42,
        "data": {"message": "operator role lacks permission"},
    }
    rc, body = _run_control_query(monkeypatch, refusal)
    assert rc == 3
    assert body["available"] is False
    assert body["command"] == "metrics.snapshot"
    assert body["code"] == "AUTH_DENIED"
    assert body["state"] == "DENIED"
    assert body["reason"] == "operator role lacks permission"
    assert body["audit_id"] == 42


def test_control_query_unreachable_is_rc4_json_not_rc3_prose(monkeypatch):
    rc, body = _run_control_query(monkeypatch, None)
    assert rc == 4
    assert body == {
        "available": False,
        "command": "metrics.snapshot",
        "error": "daemon unreachable or pipe contention",
        "reason": "daemon_unreachable",
    }


def _run_snapshot(monkeypatch, *, verify_fn, components_fn, enforcement=None):
    responses = {
        "metrics.snapshot": {"events_processed": 1},
        "forensics.verify": {"verified": True},
        "enforcement.status": enforcement or {
            "prevention_gate": "closed",
            "host_effect_confirmed": False,
        },
    }
    monkeypatch.setattr(cli, "CONTROL_API_AVAILABLE", True)
    monkeypatch.setattr(cli, "get_health_payload", lambda: {
        "state": "RUNNING",
        "degraded": False,
        "canonical_detection_policy_authority": "rust_pep",
        "authority_model": "DETECTION_ONLY_NO_HOST_EFFECT",
        "capabilities": {},
    })
    monkeypatch.setattr(cli, "query_control", lambda command, payload=None: responses.get(command))
    monkeypatch.setattr(cli, "verify_authority_invariant", verify_fn)
    monkeypatch.setattr(cli, "components_status", components_fn)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.cmd_snapshot(types.SimpleNamespace())
    return rc, json.loads(buf.getvalue())


def test_snapshot_authority_verifier_error_is_check_error_fail_closed(monkeypatch):
    def explode():
        raise RuntimeError("static scan failed")

    rc, body = _run_snapshot(
        monkeypatch,
        verify_fn=explode,
        components_fn=lambda health: [{"id": "core", "status": "running"}],
    )
    assert rc == 0
    assert body["available"] is True
    assert body["authority"]["invariant"] == "CHECK_ERROR"
    assert "static scan failed" in body["authority"]["error"]
    assert body["presentation"]["mode"] == "OBSERVE_ONLY"
    assert body["presentation"]["host_effect"] == "NOT_PROVEN"


def test_snapshot_authority_violation_is_not_controlled_enforcement(monkeypatch):
    rc, body = _run_snapshot(
        monkeypatch,
        verify_fn=lambda: False,
        components_fn=lambda health: [{"id": "core", "status": "running"}],
        enforcement={
            "prevention_gate": "open",
            "host_effect_confirmed": True,
        },
    )
    assert rc == 0
    assert body["authority"]["invariant"] == "VIOLATED"
    assert body["presentation"]["mode"] == "CONTRACT_VIOLATION"
    assert body["presentation"]["host_effect"] == "NOT_PROVEN"


def test_snapshot_components_probe_exception_is_null_with_error(monkeypatch):
    def explode(health):
        raise RuntimeError("adapter probe failed")

    rc, body = _run_snapshot(
        monkeypatch,
        verify_fn=lambda: True,
        components_fn=explode,
    )
    assert rc == 0
    assert body["available"] is True
    assert body["authority"]["invariant"] == "HELD"
    assert body["components"] is None
    assert "adapter probe failed" in body["components_error"]


def test_snapshot_components_success_has_no_error(monkeypatch):
    components = [{"id": "core", "status": "running"}]
    rc, body = _run_snapshot(
        monkeypatch,
        verify_fn=lambda: True,
        components_fn=lambda health: components,
    )
    assert rc == 0
    assert body["components"] == components
    assert body["components_error"] is None
    assert body["authority"]["invariant"] == "HELD"
    assert body["authority"]["error"] is None
