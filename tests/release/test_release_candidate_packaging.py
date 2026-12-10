"""PACKAGING-CACHE-001: a release tree carries runtime files, not test residue.

The first `f5cc38e` candidate copied `brain/aegis_brain_cython/.pytest_cache/`
into the signed tree. Its `nodeids` file changes on every test run, so the
signed bytes were not reproducible, and a shipped artifact ended up documenting
which local tests had run.
"""
from __future__ import annotations

import shutil
import sys
import pytest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import release_candidate  # noqa: E402  (tools/ is not a package)


def test_verify_tree_is_pinned_not_guessed(monkeypatch, tmp_path) -> None:
    """RC-VERIFY-PIN-001: a bare --verify must never pick a candidate by sort
    order. It accepts an explicit --dir, or a single unambiguous candidate;
    otherwise it refuses so an obsolete tree cannot be scored."""
    root = tmp_path / "T20-final"
    root.mkdir()
    monkeypatch.setattr(release_candidate, "RELEASE_ROOT", root)

    explicit = root / "466a226"
    assert release_candidate.choose_verify_tree(str(explicit)) == (explicit, "")

    (root / "466a226").mkdir()
    assert release_candidate.choose_verify_tree(None) == (root / "466a226", "")

    (root / "bece8f1").mkdir()
    tree, error = release_candidate.choose_verify_tree(None)
    assert tree is None
    assert "ambiguous" in error and "466a226" in error and "bece8f1" in error
    assert "--dir" in error


def test_cache_and_residue_names_are_excluded():
    for name in ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"):
        assert name in release_candidate.COPY_IGNORE, (
            f"{name} must not reach a signed release tree"
        )

def test_assemble_refuses_dirty_checkout_before_creating_candidate(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    release_root = tmp_path / "release"
    monkeypatch.setattr(release_candidate, "REPO", repo)
    monkeypatch.setattr(release_candidate, "RELEASE_ROOT", release_root)
    monkeypatch.setattr(release_candidate, "git", lambda *args: " M src/main.zig")

    with pytest.raises(RuntimeError, match="clean checkout"):
        release_candidate.assemble("abc1234")

    assert not (release_root / "abc1234").exists()


def test_assemble_refuses_missing_required_nose_binary_before_creating_tree(
    monkeypatch, tmp_path
):
    repo = tmp_path / "repo"
    repo.mkdir()
    release_root = tmp_path / "release"
    monkeypatch.setattr(release_candidate, "REPO", repo)
    monkeypatch.setattr(release_candidate, "RELEASE_ROOT", release_root)
    monkeypatch.setattr(release_candidate, "git", lambda *args: "")

    with pytest.raises(FileNotFoundError, match="nose/aegis-nose.exe"):
        release_candidate.assemble("abc1234")

    assert not (release_root / "abc1234").exists()


def test_assemble_never_deletes_an_existing_candidate(monkeypatch, tmp_path):
    release_root = tmp_path / "release"
    candidate = release_root / "abc1234"
    candidate.mkdir(parents=True)
    sentinel = candidate / "signatures.json"
    sentinel.write_text("preserve signed candidate\n", encoding="utf-8")
    monkeypatch.setattr(release_candidate, "RELEASE_ROOT", release_root)
    monkeypatch.setattr(
        release_candidate, "git",
        lambda *args: (_ for _ in ()).throw(AssertionError("must refuse first")),
    )

    with pytest.raises(FileExistsError, match="refusing to overwrite"):
        release_candidate.assemble("abc1234")

    assert sentinel.read_text(encoding="utf-8") == "preserve signed candidate\n"


def test_verify_requires_nose_and_both_kernel_drivers(tmp_path):
    candidate = tmp_path / "candidate"
    candidate.mkdir()
    (candidate / "SHA256SUMS").write_text("", encoding="ascii")

    ok, errors = release_candidate.verify(candidate)

    assert not ok
    assert any("bin/aegis-nose.exe" in error for error in errors)
    assert any("drivers/aegis_wfp.sys" in error for error in errors)
    assert any("drivers/aegis_minifilter.sys" in error for error in errors)


def test_copytree_keeps_runtime_files_and_drops_caches(tmp_path):
    src = tmp_path / "brain"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (src / "pkg" / "__pycache__").mkdir()
    (src / "pkg" / "__pycache__" / "module.cpython-314.pyc").write_bytes(b"junk")
    (src / ".pytest_cache" / "v" / "cache").mkdir(parents=True)
    (src / ".pytest_cache" / "v" / "cache" / "nodeids").write_text("[]\n",
                                                                  encoding="utf-8")

    out = tmp_path / "out" / "brain"
    shutil.copytree(src, out,
                    ignore=shutil.ignore_patterns(*release_candidate.COPY_IGNORE))

    copied = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    assert copied == ["pkg/module.py"]
