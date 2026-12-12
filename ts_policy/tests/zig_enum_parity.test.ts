/**
 * ts_policy/tests/zig_enum_parity.test.ts
 *
 * FFI-004 disposition (#73, item 3): a deterministic source-level parity
 * check. Instead of asserting hard-coded TypeScript values, this test parses
 * the Zig enum declarations out of `src/policy/policy_plane.zig` and compares
 * every member name and ordinal against the TypeScript enums.
 *
 * If this test fails, someone changed one side of the cross-language
 * contract without the other. Fix both sides in the same patch.
 *
 * Scope note (POLICY-IR-OPTIONAL-001): this is a shared-definition parity
 * check for the optional policy-artifact route. It is not a runtime FFI
 * harness and proves nothing about production policy integration.
 */
import { test } from "node:test";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { ConditionType, ConditionOperator, PolicyAction } from "../src/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ZIG_SOURCE = join(HERE, "..", "..", "src", "policy", "policy_plane.zig");

/** Extract `member = ordinal` pairs from a `pub const Name = enum(u8) { ... }` block. */
function zigEnumMembers(source: string, enumName: string): Map<string, number> {
  const start = source.indexOf(`pub const ${enumName} = enum(u8) {`);
  assert.notStrictEqual(start, -1, `src/policy/policy_plane.zig must define ${enumName}`);
  const end = source.indexOf("};", start);
  assert.notStrictEqual(end, -1, `${enumName} block must close`);
  const body = source.slice(start, end);
  const members = new Map<string, number>();
  for (const m of body.matchAll(/^\s{4}(\w+)\s*=\s*(\d+),\s*$/gm)) {
    members.set(m[1], Number(m[2]));
  }
  assert.ok(members.size > 0, `${enumName} must declare explicit ordinals`);
  return members;
}

/** TypeScript enum members as a name -> ordinal map. */
function tsEnumMembers(e: object): Map<string, number> {
  const members = new Map<string, number>();
  for (const [name, value] of Object.entries(e)) {
    if (typeof value === "number") members.set(name, value);
  }
  return members;
}

/** TS names are SCREAMING_SNAKE; Zig members are snake_case. */
function toSnake(name: string): string {
  return name.toLowerCase();
}

function assertParity(zigName: string, tsEnum: object): void {
  const zig = zigEnumMembers(readFileSync(ZIG_SOURCE, "utf-8"), zigName);
  const ts = tsEnumMembers(tsEnum);
  assert.equal(
    zig.size,
    ts.size,
    `${zigName}: member count diverged (zig ${zig.size} vs ts ${ts.size})`,
  );
  for (const [name, ordinal] of ts) {
    const zigOrdinal = zig.get(toSnake(name));
    assert.notStrictEqual(
      zigOrdinal,
      undefined,
      `${zigName}: TypeScript member ${name} has no Zig counterpart`,
    );
    assert.equal(
      zigOrdinal,
      ordinal,
      `${zigName}.${name}: ordinal diverged (zig ${zigOrdinal} vs ts ${ordinal})`,
    );
  }
}

test("ConditionType member names and ordinals match policy_plane.zig", () => {
  assertParity("ConditionType", ConditionType);
});

test("ConditionOperator member names and ordinals match policy_plane.zig", () => {
  assertParity("ConditionOperator", ConditionOperator);
});

test("PolicyAction member names and ordinals match policy_plane.zig PolicyActionDef", () => {
  assertParity("PolicyActionDef", PolicyAction);
});
