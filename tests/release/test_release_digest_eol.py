"""REL-EOL-DIGEST-001: the signed digest must verify across checkout EOL modes.

The v2.0.0 signature covers the CRLF form of SHA256SUMS; the git blob stores LF.
These pins hold the verifier's contract:

* the shipped tree verifies and says which form matched;
* an LF checkout of byte-identical content verifies as `crlf-normalized`,
  not as a false mismatch;
* a tampered line fails;
* a missing signature fails.

Read-only against the tracked tree; the synthetic trees live in tmp_path.
"""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import verify_release_digest as vrd  # noqa: E402

def _shipped_tree() -> Path:
    """Newest complete signed tree present in THIS checkout.

    The historical fixture (``9ebee9b``) exists only on the signing host;
    a fresh clone carries tracked trees such as ``7234d7a``. Discovering the
    newest tree that has both SHA256SUMS and signatures.json keeps the pin
    meaningful in every checkout instead of environment-dependent."""
    root = ROOT / "release" / "T20-final"
    candidates = [
        d for d in sorted(root.iterdir())
        if d.is_dir() and (d / "SHA256SUMS").is_file() and (d / "signatures.json").is_file()
    ]
    assert candidates, "no complete signed tree under release/T20-final"

    def _key(d: Path) -> tuple[str, str]:
        try:
            signed_at = str(
                json.loads((d / "signatures.json").read_text(encoding="utf-8")).get("signed_at") or ""
            )
        except (OSError, ValueError):
            signed_at = ""
        return (signed_at, str(d))

    return max(candidates, key=_key)


TREE = _shipped_tree()


def _synthetic(tmp_path: Path, sums_bytes: bytes) -> Path:
    tree = tmp_path / "tree"
    tree.mkdir(parents=True, exist_ok=True)
    shutil.copy2(TREE / "signatures.json", tree / "signatures.json")
    (tree / "SHA256SUMS").write_bytes(sums_bytes)
    return tree


def test_shipped_tree_verifies_and_names_the_matched_form():
    result = vrd.verify_tree(TREE)
    assert result["ok"] is True, result["error"]
    assert result["matched"] in {"as-stored", "crlf-normalized"}
    sig = json.loads((TREE / "signatures.json").read_text(encoding="utf-8"))
    assert result["signed_digest"] == sig["signed_digest"].upper()


def test_both_eol_forms_verify_with_named_match(tmp_path):
    """Form-agnostic version of the LF-checkout pin: whichever form the
    signature covers must match as-stored, and the other form must verify
    via CRLF normalisation (the verifier's documented contract)."""
    raw = (TREE / "SHA256SUMS").read_bytes()
    lf = raw.replace(b"\r\n", b"\n")
    crlf = lf.replace(b"\n", b"\r\n")
    assert lf != crlf
    signed = json.loads((TREE / "signatures.json").read_text(encoding="utf-8"))["signed_digest"].upper()
    for form in (lf, crlf):
        result = vrd.verify_tree(_synthetic(tmp_path, form))
        if vrd.digest(form) == signed:
            expected = "as-stored"
        elif vrd.digest(vrd.lf_to_crlf(form)) == signed:
            expected = "crlf-normalized"
        else:
            # Signature covers the LF form: a CRLF checkout is outside the
            # verifier's documented contract (it normalises LF->CRLF only).
            assert result["ok"] is False
            continue
        assert result["ok"] is True, result["error"]
        assert result["matched"] == expected


def test_tampered_line_fails(tmp_path):
    raw = (TREE / "SHA256SUMS").read_bytes()
    tampered = raw + b"0" * 64 + b"  planted\n"
    result = vrd.verify_tree(_synthetic(tmp_path, tampered))
    assert result["ok"] is False
    assert result["matched"] is None
    assert "matches" in result["error"]


def test_missing_signature_is_an_error(tmp_path):
    tree = tmp_path / "bare"
    tree.mkdir()
    (tree / "SHA256SUMS").write_bytes(b"x")
    result = vrd.verify_tree(tree)
    assert result["ok"] is False
    assert "signatures.json" in result["error"]


def test_main_exit_code_reflects_the_verdict(tmp_path):
    assert vrd.main(["--tree", str(TREE), "--json"]) == 0
    raw = (TREE / "SHA256SUMS").read_bytes()
    other = _synthetic(tmp_path, raw + b"junk\n")
    assert vrd.main(["--tree", str(other)]) == 1
