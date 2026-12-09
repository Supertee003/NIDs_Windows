"""POLICY-SIGN-001: operator-side signing for the canonical policy envelope.

The daemon verifies ``configs/policies.json`` against
``configs/policies.sig.json`` using Ed25519 trust anchors from
``configs/policy_trust.json`` (see ``src/policy/policy_signing.zig``,
CUSTODY-081). Nothing on the host produced either file, so ``aegisctl policy
verify`` could only ever answer ``SIDECAR_ABSENT``. This module is that missing
tool: generate a key, sign a document, and write the public anchors.

Rules kept from the daemon side:

* The anchor file holds PUBLIC keys only. Private key material stays in a
  per-host file outside the repository (default ``<AEGIS_DATA_ROOT>/keys``).
* The signature covers the exact bytes of the document that is on disk, and the
  sidecar carries the SHA-256 of those same bytes, because the verifier checks
  both (signature over the document, digest against it).
* Rotation is additive: writing anchors for a new ``key_id`` keeps the existing
  keys so an old sidecar keeps verifying until the operator removes it.

No enforcement, no host effect: signing only changes the evidence-verdict
label that ``policy verify`` reports.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SIDECAR_VERSION = 1
ANCHORS_VERSION = 1


class PolicySigningError(RuntimeError):
    """Refusal with a cause an operator can act on."""


def default_key_path() -> Path:
    """Per-host private key path, never inside the repository."""
    explicit = os.environ.get("AEGIS_POLICY_KEY_PATH")
    if explicit:
        return Path(explicit)
    root = os.environ.get("AEGIS_DATA_ROOT") or r"D:\AEGIS"
    return Path(root) / "keys" / "policy_signing.key"


def _private_from_hex(value: str) -> Ed25519PrivateKey:
    raw = bytes.fromhex(value)
    if len(raw) != 32:
        raise PolicySigningError("private key must be 32 bytes of hex")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def generate_keypair(key_path: Path | str | None = None, key_id: int = 1, force: bool = False) -> dict[str, Any]:
    """Create the signing key on this host. Refuses to clobber an existing key."""
    path = Path(key_path) if key_path else default_key_path()
    if path.exists() and not force:
        raise PolicySigningError(
            f"refusing to overwrite existing key at {path} (use --force to rotate)"
        )
    if key_id <= 0:
        raise PolicySigningError("key id must be a positive integer")
    key = Ed25519PrivateKey.generate()
    document = {
        "version": 1,
        "key_id": key_id,
        "private_key_hex": key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex(),
        "public_key_hex": _public_hex(key),
        "note": "operator-owned Ed25519 signing key; keep off the repository and out of backups that are shared",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # Windows ACLs govern here; the file still lives outside the tree
    return {"key_path": str(path), "key_id": key_id, "public_key_hex": document["public_key_hex"]}


def _load_key(key_path: Path | str) -> tuple[Ed25519PrivateKey, int]:
    path = Path(key_path)
    if not path.exists():
        raise PolicySigningError(f"no signing key at {path} (run `aegisctl policy keygen` first)")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicySigningError(f"unreadable key file {path}: {exc}") from exc
    key_hex = document.get("private_key_hex")
    if not isinstance(key_hex, str) or not key_hex:
        raise PolicySigningError(f"{path} has no private_key_hex")
    key_id = document.get("key_id")
    if not isinstance(key_id, int) or key_id <= 0:
        raise PolicySigningError(f"{path} has no usable key_id")
    return _private_from_hex(key_hex), key_id


def sign_document(
    doc_path: Path | str,
    key_path: Path | str | None = None,
    key_id: int | None = None,
    out_path: Path | str | None = None,
) -> dict[str, Any]:
    """Sign the exact bytes on disk and write the sidecar the daemon parses."""
    doc = Path(doc_path)
    if not doc.exists():
        raise PolicySigningError(f"no document to sign at {doc}")
    key, stored_key_id = _load_key(Path(key_path) if key_path else default_key_path())
    effective_key_id = key_id if key_id is not None else stored_key_id
    if effective_key_id != stored_key_id:
        raise PolicySigningError(
            f"key file is key_id={stored_key_id}; refusing to label the signature as {effective_key_id}"
        )
    payload = doc.read_bytes()
    if not payload:
        raise PolicySigningError(f"refusing to sign empty document {doc}")
    signature = key.sign(payload)
    sidecar = {
        "version": SIDECAR_VERSION,
        "key_id": effective_key_id,
        "ed25519_sig_hex": signature.hex(),
        "ir_sha256_hex": hashlib.sha256(payload).hexdigest(),
    }
    target = Path(out_path) if out_path else doc.with_name(doc.stem + ".sig.json")
    target.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    return {
        "signed": True,
        "document": str(doc),
        "sidecar": str(target),
        "key_id": effective_key_id,
        "bytes_signed": len(payload),
        "ir_sha256_hex": sidecar["ir_sha256_hex"],
    }


def write_anchors(
    key_path: Path | str | None = None,
    key_id: int | None = None,
    trust_path: Path | str | None = None,
) -> dict[str, Any]:
    """Write the public anchor file the daemon verifies against (additive)."""
    key, stored_key_id = _load_key(Path(key_path) if key_path else default_key_path())
    effective_key_id = key_id if key_id is not None else stored_key_id
    target = Path(trust_path) if trust_path else Path("configs") / "policy_trust.json"
    keys: list[dict[str, Any]] = []
    if target.exists():
        try:
            existing = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicySigningError(f"existing anchors at {target} are unreadable: {exc}") from exc
        for row in existing.get("keys", []) or []:
            if isinstance(row, dict) and isinstance(row.get("key_id"), int) and row.get("pubkey_hex"):
                keys.append({"key_id": row["key_id"], "pubkey_hex": row["pubkey_hex"]})
    replaced = False
    for row in keys:
        if row["key_id"] == effective_key_id:
            row["pubkey_hex"] = _public_hex(key)
            replaced = True
    if not replaced:
        keys.append({"key_id": effective_key_id, "pubkey_hex": _public_hex(key)})
    if not keys:
        raise PolicySigningError("refusing to write an empty anchor list")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"version": ANCHORS_VERSION, "keys": keys}, indent=2) + "\n", encoding="utf-8")
    return {
        "anchors": str(target),
        "key_id": effective_key_id,
        "keys": [row["key_id"] for row in keys],
        "replaced" if replaced else "added": True,
    }