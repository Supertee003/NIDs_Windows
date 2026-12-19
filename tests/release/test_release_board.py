"""E2 pins for the release board (RELEASE-BOARD-001).

`tools/final_audit.py` used to print "100% PRODUCTION VERIFIED" for a complete
*component* audit. `RC-FINAL-20261114` recorded ~85% for the *release*, so one
command said 100% and a tracked record said 85% — the contradictory-source-of-
truth condition AGENTS.md forbids. The declaration is now split, and the release
half is computed from recorded artifacts.

These pins exist because every gate below can be faked by an artifact that merely
exists. Each test is a way a false ship verdict could be produced:

  * a complete component audit read as a shippable release,
  * a `signatures.json` reference record read as a signature,
  * a PASS from a hand-fixed lab host read as a clean install,
  * an IN_PROGRESS or 21 h soak read as a 24 h soak,
  * a PASS recorded before the current runtime commit read as current truth.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "final_audit.py"


def load_tool():
    spec = importlib.util.spec_from_file_location("final_audit", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TOOL_MOD = load_tool()
INSTALL = r"C:\Program Files\AEGIS NIDS"


def facts(**over) -> dict:
    base = {
        "truth": {"ok": True, "detail": "TRUTH_VALID"},
        "evidence_index": {"ok": True, "detail": "SUMMARY_VALID"},
        "component": {"ok": True, "detail": "modules 66/66"},
        "signatures": [
            {
                "path": "release/T20-final/abc123/signatures.json",
                "signature": "MEUCIQ...",
                "public_key": "ed25519:AAA...",
                "algorithm": "ed25519",
                "signed_digest": "A" * 64,
                "actual_digest": "A" * 64,
                "per_file_verify": {"ok": True, "errors": []},
                "commit": "abc1234",
                "commit_time": "2026-11-16T08:00:00",
                "signed_at": "2026-11-16T08:05:00",
                "commit_in_history": True,
                "commit_contains_runtime": True,
                "runtime_commit": "def5678",
                "cryptographic_verified": True,
                "trust_anchor_verified": True,
            }
        ],
        "preflights": [
            {
                "path": "admin-evidence/e5/preflight-1.json",
                "verdict": "PASS",
                "failed": [],
                "loader": f'powershell.exe -File "{INSTALL}\\scripts\\boot-sequence.ps1"',
                "runtime_sha256": "a" * 64,
                "binding_checks": {
                    "image_hash_runtime": True,
                    "image_hash_wfp": True,
                    "image_hash_minifilter": True,
                    "installer_hash": True,
                },
            }
        ],
        "deploys": [
            {
                "path": "admin-evidence/deploy-1/deploy.json",
                "source_commit": "def5678",
                "runtime_sha256": "a" * 64,
            }
        ],
        "runtime_commit": "def5678",
        "soaks": [
            {
                "path": "admin-evidence/e5/soak-24h-1.json",
                "verdict": "PASS",
                "elapsed_hours": 24.4,
                "required_hours": 24.0,
                "problems": [],
                "soak_start": "2026-11-15T09:00:00",
                "checked_at": "2026-11-16T09:00:00",
                "stale": False,
            }
        ],
        "debt": {"unnamed": 528, "baseline": 528},
    }
    base.update(over)
    return base


def gates(**over) -> dict:
    return {g["id"]: g for g in TOOL_MOD.release_gates(facts(**over))}


def signed(path: str, commit: str, commit_time: str, signed_at: str, **over) -> dict:
    art = {
        "path": path,
        "signature": "MEUCIQ...",
        "public_key": "ed25519:AAA...",
        "algorithm": "ed25519",
        "signed_digest": "A" * 64,
        "actual_digest": "A" * 64,
        "per_file_verify": {"ok": True, "errors": []},
        "commit": commit,
        "commit_time": commit_time,
        "signed_at": signed_at,
        "commit_in_history": True,
        "commit_contains_runtime": True,
        "runtime_commit": "7c604d5",
        "cryptographic_verified": True,
        "trust_anchor_verified": True,
    }
    art.update(over)
    return art


def test_a_fully_evidenced_release_is_shippable() -> None:
    verdict = TOOL_MOD.release_verdict(TOOL_MOD.release_gates(facts()))
    assert verdict["shippable"] is True
    assert verdict["open"] == []


def test_an_invalid_evidence_index_keeps_the_truth_gate_closed() -> None:
    """P3-EVIDENCE-HONESTY: six gates stay six, but TRUTH_VALID is not enough."""
    opened = gates(evidence_index={"ok": False, "detail": "EVIDENCE_INDEX INVALID"})
    assert opened["truth_artifacts"]["ok"] is False
    assert "EVIDENCE_INDEX INVALID" in opened["truth_artifacts"]["detail"]
    assert len(TOOL_MOD.release_gates(facts())) == len(opened) == 6
    assert TOOL_MOD.release_verdict(
        TOOL_MOD.release_gates(facts(evidence_index={"ok": False, "detail": "invalid"}))
    )["shippable"] is False


def test_a_complete_component_audit_alone_never_closes_the_release() -> None:
    """The exact defect: Part I/II/III green, nothing else recorded."""
    only_audit = facts(signatures=[], preflights=[], soaks=[])
    opened = gates(signatures=[], preflights=[], soaks=[])
    assert opened["component_audit"]["ok"] is True
    assert TOOL_MOD.release_verdict(
        TOOL_MOD.release_gates(only_audit)
    )["shippable"] is False
    assert {"release_signature", "clean_host_e5", "soak_24h"} <= {
        gid for gid, g in opened.items() if not g["ok"]
    }


def test_the_tool_can_no_longer_print_an_unqualified_100_percent_verdict() -> None:
    import ast

    source = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(source)
    body = tree.body
    # The docstring explains the history; the executable body must not repeat
    # the claim. Drop the module docstring, then look at everything else.
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    code = "\n".join(ast.get_source_segment(source, node) or "" for node in body)
    assert "100% PRODUCTION VERIFIED" not in code, (
        "the component audit must not be declared as a whole-release verdict"
    )


def test_a_reference_record_is_not_a_signature() -> None:
    opened = gates(signatures=[{
        "path": "release/T20-final/46b93dc/signatures.json",
        "signature": None,
        "public_key": None,
        "algorithm": None,
        "signed_digest": None,
        "actual_digest": "B" * 64,
    }])
    gate = opened["release_signature"]
    assert gate["ok"] is False
    assert "reference record, not a signature" in gate["detail"]


def test_a_signature_over_the_wrong_digest_fails() -> None:
    opened = gates(signatures=[{
        "path": "release/x/signatures.json",
        "signature": "sig",
        "public_key": "key",
        "algorithm": "ed25519",
        "signed_digest": "A" * 64,
        "actual_digest": "C" * 64,
    }])
    gate = opened["release_signature"]
    assert gate["ok"] is False
    assert "SHA256SUMS hashes to" in gate["detail"]


def test_a_signature_without_the_sums_it_covers_fails() -> None:
    opened = gates(signatures=[{
        "path": "release/x/signatures.json",
        "signature": "sig",
        "public_key": "key",
        "algorithm": "ed25519",
        "signed_digest": "A" * 64,
        "actual_digest": None,
    }])
    assert opened["release_signature"]["ok"] is False


def test_the_newest_signed_tree_is_judged_not_the_first_path() -> None:
    """Alphabetical order put 7234d7a first even after 9ebee9b was rebuilt."""
    older = signed("release/T20-final/7234d7a/signatures.json", "7234d7a",
                   "2026-11-14T22:24:00", "2026-11-14T22:24:44")
    newer = signed("release/T20-final/9ebee9b/signatures.json", "9ebee9b",
                   "2026-11-15T16:13:00", "2026-11-15T16:13:36")
    gate = gates(signatures=[older, newer])["release_signature"]
    assert gate["ok"] is True
    assert "9ebee9b" in gate["detail"]
    assert "7234d7a" not in gate["detail"]


def test_a_signed_tree_that_predates_the_runtime_commit_fails() -> None:
    gate = gates(signatures=[signed(
        "release/T20-final/7234d7a/signatures.json", "7234d7a",
        "2026-11-14T22:24:00", "2026-11-14T22:24:44",
        commit_contains_runtime=False, runtime_commit="7c604d5",
    )])["release_signature"]
    assert gate["ok"] is False
    assert "does not contain the current runtime commit 7c604d5" in gate["detail"]


def test_a_signed_tree_whose_commit_is_not_in_history_fails() -> None:
    gate = gates(signatures=[signed(
        "release/T20-final/deadbee/signatures.json", "deadbee",
        "2026-11-16T00:00:00", "2026-11-16T00:01:00",
        commit_in_history=False,
    )])["release_signature"]
    assert gate["ok"] is False
    assert "not in HEAD's history" in gate["detail"]


def test_a_newer_reference_record_blocks_an_older_signature() -> None:
    """A tree built after the signed one, but never signed, is the one that ships."""
    older = signed("release/T20-final/7234d7a/signatures.json", "7234d7a",
                   "2026-11-14T22:24:00", "2026-11-14T22:24:44")
    newer = {
        "path": "release/T20-final/beef123/signatures.json",
        "signature": None,
        "public_key": None,
        "algorithm": None,
        "signed_digest": None,
        "actual_digest": "B" * 64,
        "commit": "beef123",
        "commit_time": "2026-11-16T10:00:00",
        "signed_at": None,
        "commit_in_history": True,
        "commit_contains_runtime": True,
        "runtime_commit": "7c604d5",
    }
    gate = gates(signatures=[older, newer])["release_signature"]
    assert gate["ok"] is False
    assert "newest release record" in gate["detail"]
    assert "reference record" in gate["detail"]


def test_a_newer_tampered_signature_does_not_fall_back_to_an_older_pass() -> None:
    older = signed("release/T20-final/7234d7a/signatures.json", "7234d7a",
                   "2026-11-14T22:24:00", "2026-11-14T22:24:44")
    newer = signed("release/T20-final/9ebee9b/signatures.json", "9ebee9b",
                   "2026-11-15T16:13:00", "2026-11-15T16:13:36",
                   actual_digest="C" * 64)
    gate = gates(signatures=[older, newer])["release_signature"]
    assert gate["ok"] is False
    assert "SHA256SUMS hashes to" in gate["detail"]


def test_signature_freshness_unknown_fails_closed() -> None:
    gate = gates(signatures=[signed(
        "release/T20-final/9ebee9b/signatures.json", "9ebee9b",
        "2026-11-15T16:13:00", "2026-11-15T16:13:36",
        commit_contains_runtime=None,
    )])["release_signature"]
    assert gate["ok"] is False
    assert "does not contain the current runtime commit" in gate["detail"]


def test_a_lab_host_pass_does_not_close_the_clean_host_gate() -> None:
    opened = gates(preflights=[{
        "path": "admin-evidence/host-window-006/preflight-20261114.json",
        "verdict": "PASS",
        "failed": [],
        "loader": 'powershell.exe -File "D:\\NIDs_Windows\\admin-evidence\\bootstrap.ps1"',
    }])
    gate = opened["clean_host_e5"]
    assert gate["ok"] is False
    assert "outside the install directory" in gate["detail"]


def test_an_unbound_pass_does_not_close_the_clean_host_gate() -> None:
    """PREFLIGHT-BINDING-001: a verdict written before the installer/driver hash
    binding cannot prove which bytes were installed, even with a good loader."""
    opened = gates(preflights=[{
        "path": "admin-evidence/e5-clean-host-20261120-final/preflight-20261120.json",
        "verdict": "PASS",
        "failed": [],
        "loader": f'powershell.exe -File "{INSTALL}\\scripts\\boot-sequence.ps1"',
    }])
    gate = opened["clean_host_e5"]
    assert gate["ok"] is False
    assert "predate the installer/driver hash binding" in gate["detail"]


def test_a_failed_preflight_names_the_open_check() -> None:
    opened = gates(preflights=[{
        "path": "admin-evidence/host-window-006/preflight-20261114.json",
        "verdict": "FAIL",
        "failed": ["boot_task_loader_installed"],
        "loader": 'powershell.exe -File "D:\\NIDs_Windows\\admin-evidence\\bootstrap.ps1"',
    }])
    gate = opened["clean_host_e5"]
    assert gate["ok"] is False
    assert "boot_task_loader_installed" in gate["detail"]


def test_a_preflight_from_another_bundle_does_not_close_the_clean_host_gate() -> None:
    """PREFLIGHT-FRESHNESS-001: a PASS that measured different bytes is not this
    candidate's clean install. The 2026-12-06 preflight PASSed for a bundle the
    2026-12-09 deploy never installed, and the board still read PASS."""
    opened = gates(
        preflights=[{
            "path": "admin-evidence/e5-preflight-20261206/preflight-postboot.json",
            "verdict": "PASS",
            "failed": [],
            "loader": f'powershell.exe -File "{INSTALL}\\scripts\\boot-sequence.ps1"',
            "runtime_sha256": "b" * 64,
            "binding_checks": {
                "image_hash_runtime": True,
                "image_hash_wfp": True,
                "image_hash_minifilter": True,
                "installer_hash": True,
            },
        }],
        deploys=[{
            "path": "admin-evidence/deploy-bundle-20261209/deploy.json",
            "source_commit": "def5678",
            "runtime_sha256": "a" * 64,
        }],
    )
    gate = opened["clean_host_e5"]
    assert gate["ok"] is False
    assert "describes a different bundle" in gate["detail"]


def test_a_current_bundle_preflight_closes_the_clean_host_gate() -> None:
    opened = gates()
    gate = opened["clean_host_e5"]
    assert gate["ok"] is True, gate["detail"]
    assert "from source def5678 (current)" in gate["detail"]


def test_a_preflight_without_a_runtime_hash_cannot_be_tied_to_the_bundle() -> None:
    art = {
        "path": "admin-evidence/e5/preflight-2.json",
        "verdict": "PASS",
        "failed": [],
        "loader": f'powershell.exe -File "{INSTALL}\\scripts\\boot-sequence.ps1"',
        "binding_checks": {
            "image_hash_runtime": True,
            "image_hash_wfp": True,
            "image_hash_minifilter": True,
            "installer_hash": True,
        },
    }
    gate = gates(preflights=[art])["clean_host_e5"]
    assert gate["ok"] is False
    assert "does not record the runtime hash" in gate["detail"]


def test_an_in_progress_window_does_not_close_the_soak_gate() -> None:
    opened = gates(soaks=[{
        "path": "admin-evidence/host-window-006/soak-24h-delta-latest.json",
        "verdict": "IN_PROGRESS",
        "elapsed_hours": 2.04,
        "required_hours": 24.0,
        "problems": [],
        "checked_at": "2026-11-14T19:13:00",
        "stale": False,
    }])
    gate = opened["soak_24h"]
    assert gate["ok"] is False
    assert "IN_PROGRESS at 2.04/24.0 h" in gate["detail"]


def test_a_21_hour_pass_does_not_satisfy_a_24_hour_gate() -> None:
    opened = gates(soaks=[{
        "path": "admin-evidence/host-window-006/soak-21h-budget.json",
        "verdict": "PASS",
        "elapsed_hours": 21.77,
        "required_hours": 21.0,
        "problems": [],
        "checked_at": "2026-11-14T14:41:42",
        "stale": False,
    }])
    gate = opened["soak_24h"]
    assert gate["ok"] is False
    assert "no soak artifact declares a 24 h requirement" in gate["detail"]


def test_a_pass_older_than_the_runtime_commit_does_not_close_the_gate() -> None:
    opened = gates(soaks=[{
        "path": "admin-evidence/old/soak-24h.json",
        "verdict": "PASS",
        "elapsed_hours": 25.0,
        "required_hours": 24.0,
        "problems": [],
        "checked_at": "2026-10-01T00:00:00",
        "stale": True,
    }])
    gate = opened["soak_24h"]
    assert gate["ok"] is False
    assert "predates the current runtime source commit" in gate["detail"]


def test_unknown_soak_freshness_fails_closed() -> None:
    opened = gates(soaks=[{
        "path": "admin-evidence/x/soak-24h.json",
        "verdict": "PASS",
        "elapsed_hours": 25.0,
        "required_hours": 24.0,
        "problems": [],
        "checked_at": None,
        "stale": None,
    }])
    gate = opened["soak_24h"]
    assert gate["ok"] is False
    assert "freshness cannot be established" in gate["detail"]


def test_a_newest_failing_window_is_reported_even_when_an_older_pass_exists() -> None:
    opened = gates(soaks=[
        {
            "path": "admin-evidence/old/soak-24h-pass.json",
            "verdict": "PASS",
            "elapsed_hours": 25.0,
            "required_hours": 24.0,
            "problems": [],
            "checked_at": "2026-10-01T00:00:00",
            "stale": True,
        },
        {
            "path": "admin-evidence/new/soak-24h.json",
            "verdict": "FAIL",
            "elapsed_hours": 25.0,
            "required_hours": 24.0,
            "problems": ["daemon reports DEGRADED"],
            "checked_at": "2026-11-16T00:00:00",
            "stale": False,
        },
    ])
    gate = opened["soak_24h"]
    assert gate["ok"] is False
    assert "daemon reports DEGRADED" in gate["detail"]
    assert "older PASS" in gate["detail"]


def test_evidence_debt_growth_fails_and_unknown_debt_fails_closed() -> None:
    assert gates(debt={"unnamed": 529, "baseline": 528})["evidence_debt"]["ok"] is False
    assert gates(debt={"unnamed": None, "baseline": 528})["evidence_debt"]["ok"] is False
    assert gates(debt={"unnamed": 500, "baseline": 528})["evidence_debt"]["ok"] is True


def test_every_gate_has_an_owner_and_the_set_cannot_shrink() -> None:
    opened = gates()
    assert set(opened) == {
        "truth_artifacts",
        "component_audit",
        "release_signature",
        "clean_host_e5",
        "soak_24h",
        "evidence_debt",
    }
    assert all(g["owner"] in ("none", "owner", "time") for g in opened.values())


def test_truth_failure_opens_a_gate() -> None:
    opened = gates(truth={"ok": False, "detail": "TRUTH_STALE"})
    assert opened["truth_artifacts"]["ok"] is False
    assert "TRUTH_STALE" in opened["truth_artifacts"]["detail"]


def test_windows_verified_requires_recorded_current_source_preflight() -> None:
    """BOARD-WORKTREE-INDEPENDENCE: ignored build/x64/*.sys files are not evidence."""
    base = facts()
    ok = TOOL_MOD.evaluate_windows_verified(
        base["preflights"], base["deploys"], base["runtime_commit"])
    assert ok["ok"] is True
    missing = TOOL_MOD.evaluate_windows_verified([], base["deploys"], "def5678")
    assert missing["ok"] is False
    assert "not Windows verification evidence" in missing["detail"]
    stale = TOOL_MOD.evaluate_windows_verified(
        base["preflights"], base["deploys"], "9999999")
    assert stale["ok"] is False
    stale_tree = TOOL_MOD.evaluate_windows_verified(
        base["preflights"],
        [{"path": "admin-evidence/old/deploy.json", "source_commit": "9999999",
          "runtime_sha256": "a" * 64}],
        "def5678")
    assert stale_tree["ok"] is False


def test_windows_verified_fails_closed_without_hash_binding() -> None:
    base = facts()
    unbound = [dict(base["preflights"][0], binding_checks={})]
    result = TOOL_MOD.evaluate_windows_verified(
        unbound, base["deploys"], base["runtime_commit"])
    assert result["ok"] is False
    missing_runtime = [dict(base["preflights"][0], runtime_sha256="")]
    result = TOOL_MOD.evaluate_windows_verified(
        missing_runtime, base["deploys"], base["runtime_commit"])
    assert result["ok"] is False


def test_windows_verified_no_longer_reads_ignored_build_paths() -> None:
    source = TOOL.read_text(encoding="utf-8")
    assert '"x64" / "wfp"' not in source
    assert '"x64" / "minifilter"' not in source


def test_verify_sums_passes_both_digest_spellings(tmp_path) -> None:
    """DEEP-AUDIT-20261127 #52: the packager writes uppercase digests and the
    `sha256sum` tool writes lowercase, each with an optional binary `*`.
    verify_sums compares digests, not spellings."""
    import release_candidate  # noqa: F401 — loaded via tools path below

    rc = TOOL_MOD.release_candidate
    real_dir = tmp_path / "bin"
    real_dir.mkdir()
    (real_dir / "aegis_nids.exe").write_bytes(b"runtime bytes")
    real = rc.sha256(real_dir / "aegis_nids.exe")
    for name, line in (
        ("lower", f"{real}  bin/aegis_nids.exe\n"),
        ("upper", f"{real.upper()} *bin/aegis_nids.exe\n"),
    ):
        tree = tmp_path / name
        (tree / "bin").mkdir(parents=True)
        tree.joinpath("SHA256SUMS").write_text(line, encoding="ascii")
        (tree / "bin" / "aegis_nids.exe").write_bytes(b"runtime bytes")
        ok, errors = rc.verify_sums(tree)
        assert ok, errors


def test_verify_sums_fails_on_a_tampered_listed_file(tmp_path) -> None:
    """The acceptance case from the issue: a controlled tamper of a listed
    artifact fails per-file verification while the signature over the list
    itself would still be valid."""
    import release_candidate

    rc = release_candidate
    tree = tmp_path / "tree"
    (tree / "bin").mkdir(parents=True)
    (tree / "bin" / "aegis_nids.exe").write_bytes(b"runtime bytes")
    real = rc.sha256(tree / "bin" / "aegis_nids.exe")
    (tree / "SHA256SUMS").write_text(f"{real}  bin/aegis_nids.exe\n", encoding="ascii")
    ok, errors = rc.verify_sums(tree)
    assert ok, errors
    # Tamper: one listed file changes after signing.
    (tree / "bin" / "aegis_nids.exe").write_bytes(b"tampered bytes")
    ok, errors = rc.verify_sums(tree)
    assert not ok
    assert any("digest mismatch bin/aegis_nids.exe" in e for e in errors)


def test_a_tampered_listed_file_opens_the_signature_gate() -> None:
    opened = gates(signatures=[signed(
        "release/x/signatures.json", "abc1234", "2026-11-16T08:00:00",
        "2026-11-16T08:05:00",
        per_file_verify={"ok": False, "errors": ["digest mismatch bin/aegis_nids.exe"]},
    )])
    gate = opened["release_signature"]
    assert gate["ok"] is False
    assert "digest mismatch bin/aegis_nids.exe" in gate["detail"]


def test_a_record_without_per_file_verification_fails_closed() -> None:
    opened = gates(signatures=[signed(
        "release/x/signatures.json", "abc1234", "2026-11-16T08:00:00",
        "2026-11-16T08:05:00", per_file_verify=None,
    )])
    gate = opened["release_signature"]
    assert gate["ok"] is False
    assert "no per-file verification result" in gate["detail"]
