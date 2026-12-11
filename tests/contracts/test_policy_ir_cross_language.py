"""POLICY-IR-OPTIONAL-001: mechanically compare the current TS and Zig mirror declarations.

This is repository-level source parity evidence only. The optional JSON artifact
is not a direct FFI, production policy source, or Windows ABI qualification.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TS_TYPES = (ROOT / "ts_policy" / "src" / "types.ts").read_text(encoding="utf-8")
ZIG_PLANE = (ROOT / "src" / "policy" / "policy_plane.zig").read_text(encoding="utf-8")


def _ts_enum(name: str) -> dict[str, int]:
    match = re.search(rf"export enum {re.escape(name)}\s*\{{(.*?)^\}}", TS_TYPES, re.MULTILINE | re.DOTALL)
    assert match, f"TypeScript enum {name} is missing"
    members = re.findall(r"^\s*(\w+)\s*=\s*(\d+)\s*,?\s*$", match.group(1), re.MULTILINE)
    assert members, f"TypeScript enum {name} has no explicit numeric members"
    assert len({key.lower() for key, _ in members}) == len(members), f"TypeScript enum {name} has duplicate members"
    return {key.lower(): int(value) for key, value in members}


def _zig_enum(name: str) -> dict[str, int]:
    match = re.search(
        rf"pub const {re.escape(name)} = enum\(u8\)\s*\{{(.*?)^\}};",
        ZIG_PLANE,
        re.MULTILINE | re.DOTALL,
    )
    assert match, f"Zig enum {name} is missing from policy_plane.zig"
    members = re.findall(r"^\s*(\w+)\s*=\s*(\d+)\s*,\s*$", match.group(1), re.MULTILINE)
    assert members, f"Zig enum {name} has no explicit numeric members"
    assert len({key for key, _ in members}) == len(members), f"Zig enum {name} has duplicate members"
    return {key: int(value) for key, value in members}


def _ts_const(name: str) -> int:
    match = re.search(
        rf"export const {re.escape(name)}\s*=\s*(0x[0-9a-fA-F]+|\d+)\s+as const",
        TS_TYPES,
    )
    assert match, f"TypeScript constant {name} is missing or no longer a literal"
    return int(match.group(1), 0)


def _zig_const(name: str) -> int:
    match = re.search(rf"pub const {re.escape(name)}:\s*\w+\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;", ZIG_PLANE)
    assert match, f"Zig constant {name} is missing or no longer a literal"
    return int(match.group(1), 0)


def test_current_policy_plane_enums_match_typescript_authoring_values() -> None:
    assert _ts_enum("ConditionType") == _zig_enum("ConditionType")
    assert _ts_enum("ConditionOperator") == _zig_enum("ConditionOperator")
    assert _ts_enum("PolicyAction") == _zig_enum("PolicyActionDef")


def test_current_policy_plane_magic_version_and_rule_limit_match_typescript() -> None:
    assert _ts_const("POLICY_MAGIC") == _zig_const("POLICY_MAGIC")
    assert _ts_const("POLICY_IR_VERSION") == _zig_const("POLICY_IR_VERSION")
    assert _ts_const("MAX_POLICY_RULES") == _zig_const("MAX_POLICY_RULES")
