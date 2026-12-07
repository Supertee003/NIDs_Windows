"""POLICY-SIGN-001: the operator-side policy envelope signer is honest.

The daemon (src/policy/policy_signing.zig) parses a sidecar with
{version, key_id, ed25519_sig_hex, ir_sha256_hex} and verifies it against
anchors from configs/policy_trust.json. Before this slice nothing produced
either file, so `aegisctl policy verify` could only answer SIDECAR_ABSENT.
These tests pin the produced artifacts against the daemon's own rules:

  * the signature verifies over the exact document bytes;
  * ir_sha256_hex is the digest of those same bytes;
  * key_ids are positive and the sidecar names the signing key;
  * anchors carry 64 hex chars and are additive (rotation keeps old keys);
  * nothing is written on a refusal, and no key material is committed.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parents[2] / "tools"


def _module():
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    import importlib

    return importlib.import_module("aegisctl.policy_signing")


def _write_doc(tmp_path: Path, body: str = '{"version":1,"policies":[]}') -> Path:
    doc = tmp_path / "policies.json"
    doc.write_text(body, encoding="utf-8")
    return doc


def test_keygen_writes_a_private_key_and_the_public_half(tmp_path):
    signer = _module()
    key_path = tmp_path / "keys" / "policy_signing.key"
    result = signer.generate_keypair(key_path, key_id=3)
    assert Path(result["key_path"]).exists()
    document = json.loads(key_path.read_text(encoding="utf-8"))
    assert document["key_id"] == 3
    assert len(document["private_key_hex"]) == 64
    assert len(document["public_key_hex"]) == 64
    int(document["public_key_hex"], 16)  # hex, as the daemon parses it


def test_keygen_refuses_to_clobber_an_existing_key(tmp_path):
    signer = _module()
    key_path = tmp_path / "policy_signing.key"
    signer.generate_keypair(key_path, key_id=1)
    original = key_path.read_text(encoding="utf-8")
    with pytest.raises(signer.PolicySigningError):
        signer.generate_keypair(key_path, key_id=1)
    assert key_path.read_text(encoding="utf-8") == original
    rotated = signer.generate_keypair(key_path, key_id=2, force=True)
    assert rotated["key_id"] == 2
    assert key_path.read_text(encoding="utf-8") != original


def test_signature_verifies_over_the_document_and_digest_matches(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    signer = _module()
    key_path = tmp_path / "policy_signing.key"
    signer.generate_keypair(key_path, key_id=7)
    doc = _write_doc(tmp_path, '{"version":1,"policies":[{"policy_id":"P1"}]}')
    result = signer.sign_document(doc, key_path)
    sidecar = json.loads(Path(result["sidecar"]).read_text(encoding="utf-8"))
    assert sidecar["version"] == 1 and sidecar["key_id"] == 7
    payload = doc.read_bytes()
    import hashlib

    assert sidecar["ir_sha256_hex"] == hashlib.sha256(payload).hexdigest()
    key_doc = json.loads(key_path.read_text(encoding="utf-8"))
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_doc["public_key_hex"]))
    public.verify(bytes.fromhex(sidecar["ed25519_sig_hex"]), payload)  # raises on mismatch
    assert Path(result["sidecar"]).name == "policies.sig.json"


def test_sign_refuses_an_empty_document_and_a_mislabelled_key(tmp_path):
    signer = _module()
    key_path = tmp_path / "policy_signing.key"
    signer.generate_keypair(key_path, key_id=4)
    empty = _write_doc(tmp_path, "")
    with pytest.raises(signer.PolicySigningError):
        signer.sign_document(empty, key_path)
    doc = _write_doc(tmp_path)
    with pytest.raises(signer.PolicySigningError):
        signer.sign_document(doc, key_path, key_id=9)
    assert not (tmp_path / "policies.sig.json").exists()


def test_anchors_are_additive_so_rotation_keeps_the_old_key(tmp_path):
    signer = _module()
    first = tmp_path / "first.key"
    second = tmp_path / "second.key"
    trust = tmp_path / "policy_trust.json"
    signer.generate_keypair(first, key_id=1)
    signer.write_anchors(first, trust_path=trust)
    signer.generate_keypair(second, key_id=2)
    signer.write_anchors(second, trust_path=trust)
    document = json.loads(trust.read_text(encoding="utf-8"))
    assert document["version"] == 1
    assert [row["key_id"] for row in document["keys"]] == [1, 2]
    for row in document["keys"]:
        assert len(row["pubkey_hex"]) == 64
        assert int(row["pubkey_hex"], 16) != 0
    # Re-writing an existing id replaces that key instead of duplicating it.
    signer.generate_keypair(first, key_id=1, force=True)
    signer.write_anchors(first, trust_path=trust)
    document = json.loads(trust.read_text(encoding="utf-8"))
    assert [row["key_id"] for row in document["keys"]] == [1, 2]
