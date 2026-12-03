"""CTRL-AUTH-MODEL-001: the control-plane authority model is real, not prose.

What the product actually enforces today:

  * The control pipe is a Windows named pipe whose DACL admits SYSTEM,
    Builtin Administrators and Authenticated Users (no Everyone ACE).
  * The caller's role is derived from the *impersonated client token*
    (`ImpersonateNamedPipeClient` + `OpenThreadToken` + `TokenElevation`);
    the JSON request never supplies a role. A token that cannot be read is
    denied with `AUTH_UNAVAILABLE`.
  * Every command declares a required role, and every mutation must require
    `privileged` (pinned by a Zig test in protocol.zig).
  * Every dispatch is audited with caller role, caller pid and request id.

What the product does **not** implement, and must not pretend to:

  * Per-request signatures, nonces or replay protection on control messages.
  * A signed policy-IR *promotion* path. The IR mirror is loaded once at
    startup and its Ed25519 verdict is observe-only (`g_policy_ir_verified`
    is read by metrics and policy.verify, never by a decision).

These tests pin the source facts so a future change that adds a role field to
the wire, weakens the DACL, or lets a signature verdict gate a decision fails
here first.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PIPE = REPO / "src" / "platform" / "win32_pipe.zig"
PROTOCOL = REPO / "src" / "control" / "protocol.zig"
AUDIT = REPO / "src" / "control" / "audit.zig"
DOC = REPO / "docs" / "CONTROL_AUTHORITY_MODEL.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_pipe_dacl_has_no_everyone_ace() -> None:
    text = _read(PIPE)
    match = re.search(r'CONTROL_PIPE_SDDL\s*=\s*"([^"]+)"', text)
    assert match, "CONTROL_PIPE_SDDL is not a literal string"
    sddl = match.group(1)
    assert "SY" in sddl and "BA" in sddl and "AU" in sddl, sddl
    for everyone in (";;;WD", ";;;AN", ";;;CO", ";;;GU"):
        assert everyone not in sddl, f"DACL widened to {everyone}: {sddl}"


def test_role_comes_from_the_impersonated_token() -> None:
    text = _read(PIPE)
    assert "ImpersonateNamedPipeClient" in text
    assert "OpenThreadToken" in text
    assert "TokenElevation" in text
    assert "AUTH_UNAVAILABLE" in text, "an unreadable token must be denied, not defaulted"
    assert "never supplies a role" in text, (
        "the comment that states the trust boundary was removed"
    )


def test_every_mutation_requires_privileged_role() -> None:
    text = _read(PROTOCOL)
    assert 'test "contracts: every mutation requires an elevated caller (S1-04)"' in text, (
        "the whole-table mutation-role assertion is gone"
    )
    assert "try std.testing.expectEqual(Role.privileged, c.required_role)" in text


def test_dispatch_is_audited_with_caller_identity() -> None:
    text = _read(AUDIT)
    for field in ("caller_role", "caller_pid", "request_id", "command_name"):
        assert field in text, f"audit entry lost {field}"


def test_no_signed_policy_promotion_command_exists() -> None:
    text = _read(PROTOCOL)
    names = set(re.findall(r'\.name\s*=\s*"([^"]+)"', text))
    assert names, "could not read command names from protocol.zig"
    offenders = sorted(n for n in names if "promote" in n or "import" in n)
    assert not offenders, (
        "a policy promotion/import command appeared; it needs a signature, "
        "trust-anchor, audit and rollback contract before it can exist: "
        f"{offenders}"
    )


def test_policy_ir_signature_verdict_is_observe_only() -> None:
    allowed = {
        "src/control/handler_registry.zig",   # metrics + policy.verify read surface
        "src/daemon.zig",                     # startup store
        "src/pipeline/runtime_state.zig",     # declaration
        "src/policy/policy_signing.zig",      # verifier
    }
    hits = set()
    for path in (REPO / "src").rglob("*.zig"):
        if "g_policy_ir_verified" in _read(path):
            hits.add(str(path.relative_to(REPO)).replace("\\", "/"))
    assert hits <= allowed, (
        "the signature verdict is now read outside the observe-only surfaces; "
        f"a decision may depend on it: {sorted(hits - allowed)}"
    )


def test_authority_model_doc_states_the_boundary() -> None:
    text = _read(DOC)
    for needle in ("ImpersonateNamedPipeClient", "privileged", "observe-only",
                   "not implemented", "Authenticated Users"):
        assert needle in text, f"authority model doc does not state {needle!r}"
