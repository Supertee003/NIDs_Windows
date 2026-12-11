// Legacy PATCH-39 forensic contract declarations and current receipt tests
// AEGIS NIDS v5.0+ -- not the canonical TypeScript Policy IR schema
//
// Scope:
//   1. Retired forensic PolicyIR header retained for historical tests only
//   2. Zig → Rust Shield: FFI (advisory screening only — PEP-001)
//   3. Policy enum contracts: must match across all languages

const std = @import("std");

// ============================================================================
// Legacy Contract 1: retired TypeScript Policy IR layout
// ============================================================================

/// Legacy forensic header retained for historical contract tests only.
/// Current TypeScript representation B is `src/policy/policy_plane.zig`; this
/// struct is not its JSON schema or a binary ABI.
pub const PolicyIR = extern struct {
    version: u16,
    rule_count: u16,
    ruleset_id: u32,
    created_ms: u64,
    hash: u64, // SipHash of ruleset for fast comparison
};

pub const POLICY_IR_MAGIC: u32 = 0x504F4C49; // Legacy "POLI"; not representation B.

/// Legacy packed policy rule; not the current TypeScript JSON rule shape.
pub const PolicyRule = extern struct {
    id: u32,
    action: u8, // PolicyAction
    severity: u8,
    condition_type: u8, // 0=always, 1=src_ip, 2=dst_ip, 3=port, 4=protocol, 5=regex
    reserved1: u8,
    reserved2: u32,
    condition_data: [32]u8, // Packed condition data
};

/// Legacy forensic condition ordinals; current representation B is in policy_plane.zig.
pub const ConditionType = enum(u8) {
    always = 0,
    src_ip = 1,
    dst_ip = 2,
    port = 3,
    protocol = 4,
    regex = 5,
};

// ============================================================================
// Contract 2: Shield screening surface (PEP-001)
// ============================================================================

// REMOVED (PEP-001, 2026-10-17): the ShieldScore* and ShieldPep* mirrors
// described scoring/PEP wire formats no component implements ("the shield
// C-ABI shim"; see GAP-007 / EVIDENCE_INDEX EVT-228). The runtime screening
// surface is `aegis_shield_screen` (shield/src/lib.rs, DynLib-only from
// src/policy/shield_screen.zig); every enforcement contract lives in the
// canonical PEP ABI (rust-src/lib.rs + src/policy/pep_bindings.zig).

// ============================================================================
// Contract 3: Policy Enum Contracts (must match across all languages)
// ============================================================================

/// PolicyAction enum values (must match Zig/TypeScript/Rust/Go/C++/Python).
pub const PolicyAction = enum(u8) {
    allow = 0,
    alert = 1,
    block = 2,
    quarantine = 3,
    rate_limit = 4,
    log_only = 5,
};

/// Severity enum values (must match across all languages).
pub const Severity = enum(u8) {
    low = 0,
    medium = 1,
    high = 2,
    critical = 3,
};

/// Enforcement status values for the frozen wire/forensic byte (must match
/// across all languages). This is the 4-value space documented on
/// `canonical_event.zig` enforcement_status. The receipt vocabulary
/// (`policy/enforcement_receipt.zig`) is richer and must cross into this space
/// through `EnforcementStatus.wireStatus`, never by ordinal reinterpretation.
pub const EnforcementStatus = enum(u8) {
    pending = 0,
    enforced = 1,
    failed = 2,
    rolled_back = 3,
};

test "receipt status vocabulary maps onto the frozen wire space" {
    const receipt = @import("../policy/enforcement_receipt.zig");
    // The two spaces share their first three ordinals...
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(receipt.EnforcementStatus.pending));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(receipt.EnforcementStatus.enforced));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(receipt.EnforcementStatus.failed));
    // ...and diverge after them: receipt 3 is `unavailable`, wire 3 is
    // `rolled_back`. A raw ordinal read across the boundary would report a
    // failed provider as a completed rollback.
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(receipt.EnforcementStatus.unavailable));
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(EnforcementStatus.rolled_back));
    try std.testing.expectEqual(@as(u8, 4), @intFromEnum(receipt.EnforcementStatus.rolled_back));

    // The mapping is total and only `enforced` may claim a host effect.
    try std.testing.expectEqual(@as(u8, 1), receipt.EnforcementStatus.enforced.wireStatus());
    try std.testing.expectEqual(@as(u8, 3), receipt.EnforcementStatus.rolled_back.wireStatus());
    try std.testing.expectEqual(@as(u8, 0), receipt.EnforcementStatus.pending.wireStatus());
    for ([_]receipt.EnforcementStatus{
        .pending,
        .failed,
        .unavailable,
        .rolled_back,
        .simulated,
    }) |status| {
        try std.testing.expect(status.wireStatus() != 1);
    }
}

// ============================================================================
// Tests
// ============================================================================

test "Legacy forensic PolicyIR header size is bounded" {
    try std.testing.expect(@sizeOf(PolicyIR) > 0);
    try std.testing.expect(@sizeOf(PolicyIR) <= 64);
}

test "Legacy forensic PolicyRule record size is bounded" {
    try std.testing.expect(@sizeOf(PolicyRule) > 0);
    try std.testing.expect(@sizeOf(PolicyRule) <= 128);
}

test "Legacy forensic ConditionType enum values remain explicit" {
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(ConditionType.always));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(ConditionType.src_ip));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(ConditionType.dst_ip));
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(ConditionType.port));
    try std.testing.expectEqual(@as(u8, 4), @intFromEnum(ConditionType.protocol));
    try std.testing.expectEqual(@as(u8, 5), @intFromEnum(ConditionType.regex));
}

test "Policy enum: PolicyAction values match cross-language contract" {
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(PolicyAction.allow));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(PolicyAction.alert));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(PolicyAction.block));
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(PolicyAction.quarantine));
    try std.testing.expectEqual(@as(u8, 4), @intFromEnum(PolicyAction.rate_limit));
    try std.testing.expectEqual(@as(u8, 5), @intFromEnum(PolicyAction.log_only));
}

test "Policy enum: Severity values match cross-language contract" {
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(Severity.low));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(Severity.medium));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(Severity.high));
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(Severity.critical));
}

test "Policy enum: EnforcementStatus values match cross-language contract" {
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(EnforcementStatus.pending));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(EnforcementStatus.enforced));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(EnforcementStatus.failed));
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(EnforcementStatus.rolled_back));
}

// ============================================================================
// Legacy workstream FFI-004: TypeScript policy artifact disposition
// ============================================================================
// The current boundary is the optional JSON artifact flow (POLICY-IR-OPTIONAL-001),
// not a direct FFI. Compare authoring values against policy_plane.zig (the
// representation-B mirror), not the legacy declarations above.

/// TypeScript ConditionType values (from ts_policy/src/types.ts).
/// These MUST match the current Zig mirror enum in policy_plane.zig.
const TS_CONDITION_SRC_IP: u8 = 0;
const TS_CONDITION_DST_IP: u8 = 1;
const TS_CONDITION_SRC_PORT: u8 = 2;
const TS_CONDITION_DST_PORT: u8 = 3;
const TS_CONDITION_PROTOCOL: u8 = 4;
const TS_CONDITION_RULE_ID: u8 = 5;
const TS_CONDITION_VERDICT: u8 = 6;
const TS_CONDITION_THREAT_INTEL_SEVERITY: u8 = 7;
const TS_CONDITION_TIME_WINDOW: u8 = 8;

/// TypeScript ConditionOperator values (from ts_policy/src/types.ts).
const TS_OP_EQUALS: u8 = 0;
const TS_OP_NOT_EQUALS: u8 = 1;
const TS_OP_GREATER_THAN: u8 = 2;
const TS_OP_LESS_THAN: u8 = 3;
const TS_OP_IN_RANGE: u8 = 4;
const TS_OP_MATCHES_ANY: u8 = 5;

/// TypeScript PolicyAction values (from ts_policy/src/types.ts).
const TS_ACTION_ALLOW: u8 = 0;
const TS_ACTION_ALERT: u8 = 1;
const TS_ACTION_BLOCK: u8 = 2;
const TS_ACTION_QUARANTINE: u8 = 3;
const TS_ACTION_RATE_LIMIT: u8 = 4;
const TS_ACTION_LOG_ONLY: u8 = 5;

/// TypeScript magic/version (from ts_policy/src/types.ts).
const TS_POLICY_MAGIC: u32 = 0x504f4c31; // "POL1"
const TS_POLICY_IR_VERSION: u16 = 1;
const TS_MAX_POLICY_RULES: u16 = 256;

test "FFI-004: TypeScript PolicyAction matches Zig PolicyAction" {
    // TS: ALLOW=0, ALERT=1, BLOCK=2, QUARANTINE=3, RATE_LIMIT=4, LOG_ONLY=5
    try std.testing.expectEqual(@as(u8, 0), TS_ACTION_ALLOW);
    try std.testing.expectEqual(@as(u8, 1), TS_ACTION_ALERT);
    try std.testing.expectEqual(@as(u8, 2), TS_ACTION_BLOCK);
    try std.testing.expectEqual(@as(u8, 3), TS_ACTION_QUARANTINE);
    try std.testing.expectEqual(@as(u8, 4), TS_ACTION_RATE_LIMIT);
    try std.testing.expectEqual(@as(u8, 5), TS_ACTION_LOG_ONLY);

    const plane = @import("../policy/policy_plane.zig");
    try std.testing.expectEqual(TS_ACTION_ALLOW, @intFromEnum(plane.PolicyActionDef.allow));
    try std.testing.expectEqual(TS_ACTION_ALERT, @intFromEnum(plane.PolicyActionDef.alert));
    try std.testing.expectEqual(TS_ACTION_BLOCK, @intFromEnum(plane.PolicyActionDef.block));
    try std.testing.expectEqual(TS_ACTION_QUARANTINE, @intFromEnum(plane.PolicyActionDef.quarantine));
    try std.testing.expectEqual(TS_ACTION_RATE_LIMIT, @intFromEnum(plane.PolicyActionDef.rate_limit));
    try std.testing.expectEqual(TS_ACTION_LOG_ONLY, @intFromEnum(plane.PolicyActionDef.log_only));
}

test "FFI-004: TypeScript ConditionType matches Zig ConditionType" {
    // Both current representation-B declarations contain these same values.
    try std.testing.expectEqual(@as(u8, 0), TS_CONDITION_SRC_IP);
    try std.testing.expectEqual(@as(u8, 1), TS_CONDITION_DST_IP);
    try std.testing.expectEqual(@as(u8, 2), TS_CONDITION_SRC_PORT);
    try std.testing.expectEqual(@as(u8, 3), TS_CONDITION_DST_PORT);
    try std.testing.expectEqual(@as(u8, 4), TS_CONDITION_PROTOCOL);
    try std.testing.expectEqual(@as(u8, 5), TS_CONDITION_RULE_ID);
    try std.testing.expectEqual(@as(u8, 6), TS_CONDITION_VERDICT);
    try std.testing.expectEqual(@as(u8, 7), TS_CONDITION_THREAT_INTEL_SEVERITY);
    try std.testing.expectEqual(@as(u8, 8), TS_CONDITION_TIME_WINDOW);

    const plane = @import("../policy/policy_plane.zig");
    try std.testing.expectEqual(TS_CONDITION_SRC_IP, @intFromEnum(plane.ConditionType.src_ip));
    try std.testing.expectEqual(TS_CONDITION_DST_IP, @intFromEnum(plane.ConditionType.dst_ip));
    try std.testing.expectEqual(TS_CONDITION_SRC_PORT, @intFromEnum(plane.ConditionType.src_port));
    try std.testing.expectEqual(TS_CONDITION_DST_PORT, @intFromEnum(plane.ConditionType.dst_port));
    try std.testing.expectEqual(TS_CONDITION_PROTOCOL, @intFromEnum(plane.ConditionType.protocol));
    try std.testing.expectEqual(TS_CONDITION_RULE_ID, @intFromEnum(plane.ConditionType.rule_id));
    try std.testing.expectEqual(TS_CONDITION_VERDICT, @intFromEnum(plane.ConditionType.verdict));
    try std.testing.expectEqual(TS_CONDITION_THREAT_INTEL_SEVERITY, @intFromEnum(plane.ConditionType.threat_intel_severity));
    try std.testing.expectEqual(TS_CONDITION_TIME_WINDOW, @intFromEnum(plane.ConditionType.time_window));
}

test "FFI-004: TypeScript ConditionOperator values documented" {
    // TS operator values match the current policy-plane mirror.
    try std.testing.expectEqual(@as(u8, 0), TS_OP_EQUALS);
    try std.testing.expectEqual(@as(u8, 1), TS_OP_NOT_EQUALS);
    try std.testing.expectEqual(@as(u8, 2), TS_OP_GREATER_THAN);
    try std.testing.expectEqual(@as(u8, 3), TS_OP_LESS_THAN);
    try std.testing.expectEqual(@as(u8, 4), TS_OP_IN_RANGE);
    try std.testing.expectEqual(@as(u8, 5), TS_OP_MATCHES_ANY);
    const plane = @import("../policy/policy_plane.zig");
    try std.testing.expectEqual(TS_OP_EQUALS, @intFromEnum(plane.ConditionOperator.equals));
    try std.testing.expectEqual(TS_OP_NOT_EQUALS, @intFromEnum(plane.ConditionOperator.not_equals));
    try std.testing.expectEqual(TS_OP_GREATER_THAN, @intFromEnum(plane.ConditionOperator.greater_than));
    try std.testing.expectEqual(TS_OP_LESS_THAN, @intFromEnum(plane.ConditionOperator.less_than));
    try std.testing.expectEqual(TS_OP_IN_RANGE, @intFromEnum(plane.ConditionOperator.in_range));
    try std.testing.expectEqual(TS_OP_MATCHES_ANY, @intFromEnum(plane.ConditionOperator.matches_any));
}

test "FFI-004: TypeScript magic/version matches Zig contract" {
    // This is the optional representation-B artifact, not the legacy POLI header.
    try std.testing.expectEqual(@as(u32, 0x504f4c31), TS_POLICY_MAGIC);
    try std.testing.expectEqual(@as(u16, 1), TS_POLICY_IR_VERSION);
    try std.testing.expectEqual(@as(u16, 256), TS_MAX_POLICY_RULES);
    const plane = @import("../policy/policy_plane.zig");
    try std.testing.expectEqual(TS_POLICY_MAGIC, plane.POLICY_MAGIC);
    try std.testing.expectEqual(TS_POLICY_IR_VERSION, plane.POLICY_IR_VERSION);
    try std.testing.expectEqual(@as(usize, TS_MAX_POLICY_RULES), plane.MAX_POLICY_RULES);
}
