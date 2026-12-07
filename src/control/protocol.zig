//! control/protocol.zig — AEGIS NIDS Control Protocol v2
//!
//! Defines the complete command contract for all control plane operations.
//! Every command flows through: Envelope → Authorization → Handler → Postcondition → Audit
//!
//! SECURITY (P0.4): Commands are role-gated. The pipe handler MUST check
//! authorization before dispatching to any handler.

const std = @import("std");

pub const CONTROL_PROTOCOL_VERSION: u16 = 2;
pub const CONTROL_NONCE_BYTES: usize = 16;

// ============================================================
// Command Enum — all 33 control commands
// ============================================================

pub const Command = enum(u16) {
    // --- system domain ---
    system_status = 100,
    system_health = 101,
    system_version = 102,
    system_diagnose = 103,

    // --- runtime domain ---
    runtime_start = 200,
    runtime_stop = 201,
    runtime_restart = 202,

    // --- rules domain ---
    rules_list = 300,
    rules_show = 301,
    rules_validate = 302,
    rules_reload = 303,

    // --- events domain ---
    events_count = 400,
    events_stats = 401,
    events_tail = 402,
    queue_stats = 403,

    // --- incidents domain ---
    incidents_list = 500,
    incidents_show = 501,
    // XDR-WIRE-001: advisory read-only evidence view (no action field).
    xdr_list = 510,
    // XDR-005-B: replay-verify persisted advisory snapshots (read-only).
    xdr_verify = 511,

    // --- sensor domain (acquisition binding; never a host effect) ---
    // SENSOR-BIND-002: the packet sensor's adapter is operator-selectable at
    // runtime. bind changes ACQUISITION only: no policy, no PEP, no WFP
    // mutation, no host effect.
    sensor_adapters = 520,
    sensor_bind = 521,

    // --- policy domain ---
    policy_list = 600,
    policy_validate = 601,
    policy_verify = 602,
    policy_simulate = 603,
    // POLICY-MUTATE-001: evidence-verdict control only. enable/disable move an
    // atomic label gate; reload swaps the live PolicySet. None gates detection
    // or reaches a host effect.
    policy_enable = 604,
    policy_disable = 605,
    policy_reload = 606,

    // --- forensics domain ---
    forensics_list = 700,
    forensics_show = 701,
    forensics_verify = 702,
    forensics_export = 703,
    forensics_replay = 704,

    // --- enforcement domain ---
    enforcement_status = 800,
    enforcement_simulate = 801,
    enforcement_verify = 802,
    enforcement_block = 803,
    enforcement_unblock = 804,
    enforcement_two_person = 805,
    enforcement_approve = 806,
    enforcement_quarantine = 807,

    // --- metrics/logs domain ---
    metrics_snapshot = 900,
    logs_tail = 901,

    // --- federation domain (read-only cluster status) ---
    federation_status = 1000,

    // --- special ---
    daemon_shutdown = 9999,

    pub fn fromString(s: []const u8) ?Command {
        const map = [_]struct { name: []const u8, cmd: Command }{
            .{ .name = "system.status", .cmd = .system_status },
            .{ .name = "system.health", .cmd = .system_health },
            .{ .name = "system.version", .cmd = .system_version },
            .{ .name = "system.diagnose", .cmd = .system_diagnose },
            .{ .name = "runtime.start", .cmd = .runtime_start },
            .{ .name = "runtime.stop", .cmd = .runtime_stop },
            .{ .name = "runtime.restart", .cmd = .runtime_restart },
            .{ .name = "rules.list", .cmd = .rules_list },
            .{ .name = "rules.show", .cmd = .rules_show },
            .{ .name = "rules.validate", .cmd = .rules_validate },
            .{ .name = "rules.reload", .cmd = .rules_reload },
            .{ .name = "events.count", .cmd = .events_count },
            .{ .name = "events.stats", .cmd = .events_stats },
            .{ .name = "events.tail", .cmd = .events_tail },
            .{ .name = "queue.stats", .cmd = .queue_stats },
            .{ .name = "incidents.list", .cmd = .incidents_list },
            .{ .name = "incidents.show", .cmd = .incidents_show },
            .{ .name = "xdr.list", .cmd = .xdr_list },
            .{ .name = "xdr.verify", .cmd = .xdr_verify },
            .{ .name = "sensor.adapters", .cmd = .sensor_adapters },
            .{ .name = "sensor.bind", .cmd = .sensor_bind },
            .{ .name = "policy.list", .cmd = .policy_list },
            .{ .name = "policy.validate", .cmd = .policy_validate },
            .{ .name = "policy.verify", .cmd = .policy_verify },
            .{ .name = "policy.simulate", .cmd = .policy_simulate },
            .{ .name = "policy.enable", .cmd = .policy_enable },
            .{ .name = "policy.disable", .cmd = .policy_disable },
            .{ .name = "policy.reload", .cmd = .policy_reload },
            .{ .name = "forensics.list", .cmd = .forensics_list },
            .{ .name = "forensics.show", .cmd = .forensics_show },
            .{ .name = "forensics.verify", .cmd = .forensics_verify },
            .{ .name = "forensics.export", .cmd = .forensics_export },
            .{ .name = "forensics.replay", .cmd = .forensics_replay },
            .{ .name = "enforcement.status", .cmd = .enforcement_status },
            .{ .name = "enforcement.simulate", .cmd = .enforcement_simulate },
            .{ .name = "enforcement.verify", .cmd = .enforcement_verify },
            .{ .name = "enforcement.block", .cmd = .enforcement_block },
            .{ .name = "enforcement.unblock", .cmd = .enforcement_unblock },
            .{ .name = "enforcement.two_person", .cmd = .enforcement_two_person },
            .{ .name = "enforcement.approve", .cmd = .enforcement_approve },
            .{ .name = "enforcement.quarantine", .cmd = .enforcement_quarantine },
            .{ .name = "metrics.snapshot", .cmd = .metrics_snapshot },
            .{ .name = "logs.tail", .cmd = .logs_tail },
            .{ .name = "federation.status", .cmd = .federation_status },
            .{ .name = "daemon.shutdown", .cmd = .daemon_shutdown },
            // Legacy aliases
            .{ .name = "status", .cmd = .system_status },
            .{ .name = "health", .cmd = .system_health },
            .{ .name = "health.check", .cmd = .system_health },
            .{ .name = "version", .cmd = .system_version },
        };
        for (map) |entry| {
            if (std.mem.eql(u8, s, entry.name)) return entry.cmd;
        }
        return null;
    }

    pub fn domain(self: Command) []const u8 {
        const v = @intFromEnum(self);
        if (v >= 100 and v < 200) return "system";
        if (v >= 200 and v < 300) return "runtime";
        if (v >= 300 and v < 400) return "rules";
        if (v >= 400 and v < 500) return "events";
        if (v >= 500 and v < 600) return "incidents";
        if (v >= 600 and v < 700) return "policy";
        if (v >= 700 and v < 800) return "forensics";
        if (v >= 800 and v < 900) return "enforcement";
        if (v >= 900 and v < 1000) return "metrics";
        if (v >= 1000 and v < 1100) return "federation";
        return "special";
    }
};

// ============================================================
// Roles — hierarchical authorization
// ============================================================

pub const Role = enum(u8) {
    /// Read-only: status, health, version, list commands
    read = 0,
    /// Operational: reload, validate, simulate commands
    operate = 1,
    /// Privileged: start, stop, restart, shutdown, export, replay
    privileged = 2,

    pub fn level(self: Role) u8 {
        return @intFromEnum(self);
    }

    pub fn can(self: Role, required: Role) bool {
        return self.level() >= required.level();
    }

    pub fn fromString(s: []const u8) ?Role {
        if (std.mem.eql(u8, s, "read")) return .read;
        if (std.mem.eql(u8, s, "operate")) return .operate;
        if (std.mem.eql(u8, s, "privileged")) return .privileged;
        return null;
    }

    pub fn toString(self: Role) []const u8 {
        return switch (self) {
            .read => "read",
            .operate => "operate",
            .privileged => "privileged",
        };
    }
};

// ============================================================
// Command Contract — metadata for each command
// ============================================================

pub const CommandContract = struct {
    command: Command,
    name: []const u8,
    required_role: Role,
    description: []const u8,
    /// Whether this command triggers a mutation (state change)
    is_mutation: bool,
    /// Whether this command requires a postcondition check
    has_postcondition: bool,
};

/// Returns the contract for a given command.
pub fn contract(cmd: Command) CommandContract {
    return switch (cmd) {
        // --- system domain (read-only) ---
        .system_status => .{ .command = cmd, .name = "system.status", .required_role = .read, .description = "Show daemon status", .is_mutation = false, .has_postcondition = false },
        .system_health => .{ .command = cmd, .name = "system.health", .required_role = .read, .description = "Health check", .is_mutation = false, .has_postcondition = false },
        .system_version => .{ .command = cmd, .name = "system.version", .required_role = .read, .description = "Show version", .is_mutation = false, .has_postcondition = false },
        .system_diagnose => .{ .command = cmd, .name = "system.diagnose", .required_role = .read, .description = "Run diagnostics", .is_mutation = false, .has_postcondition = false },

        // --- runtime domain (privileged mutations) ---
        .runtime_start => .{ .command = cmd, .name = "runtime.start", .required_role = .privileged, .description = "Start runtime", .is_mutation = true, .has_postcondition = true },
        .runtime_stop => .{ .command = cmd, .name = "runtime.stop", .required_role = .privileged, .description = "Stop runtime", .is_mutation = true, .has_postcondition = true },
        .runtime_restart => .{ .command = cmd, .name = "runtime.restart", .required_role = .privileged, .description = "Restart runtime", .is_mutation = true, .has_postcondition = true },

        // --- rules domain ---
        .rules_list => .{ .command = cmd, .name = "rules.list", .required_role = .read, .description = "List rules", .is_mutation = false, .has_postcondition = false },
        .rules_show => .{ .command = cmd, .name = "rules.show", .required_role = .read, .description = "Show rule details", .is_mutation = false, .has_postcondition = false },
        .rules_validate => .{ .command = cmd, .name = "rules.validate", .required_role = .read, .description = "Validate rules", .is_mutation = false, .has_postcondition = false },
        .rules_reload => .{ .command = cmd, .name = "rules.reload", .required_role = .privileged, .description = "Reload rules into engine", .is_mutation = true, .has_postcondition = true },

        // --- events domain ---
        .events_count => .{ .command = cmd, .name = "events.count", .required_role = .read, .description = "Event count", .is_mutation = false, .has_postcondition = false },
        .events_stats => .{ .command = cmd, .name = "events.stats", .required_role = .read, .description = "Event statistics", .is_mutation = false, .has_postcondition = false },
        .events_tail => .{ .command = cmd, .name = "events.tail", .required_role = .read, .description = "Recent events", .is_mutation = false, .has_postcondition = false },
        .queue_stats => .{ .command = cmd, .name = "queue.stats", .required_role = .read, .description = "Queue ingress per source plus pipeline latency snapshot", .is_mutation = false, .has_postcondition = false },

        // --- incidents domain ---
        .incidents_list => .{ .command = cmd, .name = "incidents.list", .required_role = .read, .description = "List incidents", .is_mutation = false, .has_postcondition = false },
        .incidents_show => .{ .command = cmd, .name = "incidents.show", .required_role = .read, .description = "Show incident details", .is_mutation = false, .has_postcondition = false },
        .xdr_list => .{ .command = cmd, .name = "xdr.list", .required_role = .read, .description = "List advisory XDR evidence incidents (read-only, never a host action)", .is_mutation = false, .has_postcondition = false },
        .xdr_verify => .{ .command = cmd, .name = "xdr.verify", .required_role = .read, .description = "Replay-verify persisted advisory XDR snapshots (read-only, never a host action)", .is_mutation = false, .has_postcondition = false },

        // --- sensor domain (acquisition binding only) ---
        .sensor_adapters => .{ .command = cmd, .name = "sensor.adapters", .required_role = .read, .description = "List Npcap adapters and the sensor's current binding", .is_mutation = false, .has_postcondition = false },
        // S1-04: a rebind changes what the NIDS watches, so it is a mutation and
        // therefore privileged. It still reaches no host effect: the only thing
        // it moves is which adapter the acquisition process opens.
        .sensor_bind => .{ .command = cmd, .name = "sensor.bind", .required_role = .privileged, .description = "Rebind the packet sensor to another adapter (acquisition only; no host effect)", .is_mutation = true, .has_postcondition = true },

        // --- policy domain ---
        .policy_list => .{ .command = cmd, .name = "policy.list", .required_role = .read, .description = "List policies", .is_mutation = false, .has_postcondition = false },
        .policy_validate => .{ .command = cmd, .name = "policy.validate", .required_role = .read, .description = "Validate policies", .is_mutation = false, .has_postcondition = false },
        .policy_verify => .{ .command = cmd, .name = "policy.verify", .required_role = .operate, .description = "Verify policy signatures", .is_mutation = false, .has_postcondition = false },
        .policy_simulate => .{ .command = cmd, .name = "policy.simulate", .required_role = .operate, .description = "Simulate policy execution", .is_mutation = false, .has_postcondition = false },
        // POLICY-MUTATE-001: privileged because these mutate the live
        // evidence-verdict gate/set, but the mutation never gates detection
        // and never authorizes a host effect (postcondition is read-back).
        .policy_enable => .{ .command = cmd, .name = "policy.enable", .required_role = .privileged, .description = "Enable policy evidence verdicts (no detection or host effect)", .is_mutation = true, .has_postcondition = true },
        .policy_disable => .{ .command = cmd, .name = "policy.disable", .required_role = .privileged, .description = "Disable policy evidence verdicts (detection unaffected)", .is_mutation = true, .has_postcondition = true },
        .policy_reload => .{ .command = cmd, .name = "policy.reload", .required_role = .privileged, .description = "Reload configs/policies.json into the live evidence-verdict set", .is_mutation = true, .has_postcondition = true },

        // --- forensics domain ---
        .forensics_list => .{ .command = cmd, .name = "forensics.list", .required_role = .read, .description = "List forensic records", .is_mutation = false, .has_postcondition = false },
        .forensics_show => .{ .command = cmd, .name = "forensics.show", .required_role = .read, .description = "Show forensic record", .is_mutation = false, .has_postcondition = false },
        .forensics_verify => .{ .command = cmd, .name = "forensics.verify", .required_role = .operate, .description = "Verify forensic integrity", .is_mutation = false, .has_postcondition = false },
        .forensics_export => .{ .command = cmd, .name = "forensics.export", .required_role = .privileged, .description = "Export forensic data", .is_mutation = true, .has_postcondition = true },
        .forensics_replay => .{ .command = cmd, .name = "forensics.replay", .required_role = .privileged, .description = "Replay forensic sequence", .is_mutation = true, .has_postcondition = true },

        // --- enforcement domain ---
        .enforcement_status => .{ .command = cmd, .name = "enforcement.status", .required_role = .read, .description = "Enforcement status", .is_mutation = false, .has_postcondition = false },
        .enforcement_simulate => .{ .command = cmd, .name = "enforcement.simulate", .required_role = .operate, .description = "Simulate enforcement", .is_mutation = false, .has_postcondition = false },
        .enforcement_verify => .{ .command = cmd, .name = "enforcement.verify", .required_role = .operate, .description = "Verify enforcement", .is_mutation = false, .has_postcondition = false },
        .enforcement_block => .{ .command = cmd, .name = "enforcement.block", .required_role = .privileged, .description = "Block an exact IP/port/protocol flow through Rust PEP", .is_mutation = true, .has_postcondition = true },
        .enforcement_unblock => .{ .command = cmd, .name = "enforcement.unblock", .required_role = .privileged, .description = "Remove an exact filter by EnforcementReceipt filter_id", .is_mutation = true, .has_postcondition = true },
        .enforcement_two_person => .{ .command = cmd, .name = "enforcement.two_person", .required_role = .privileged, .description = "Enable/disable the two-person rule for high-severity BLOCKs (Rust PEP)", .is_mutation = true, .has_postcondition = true },
        .enforcement_approve => .{ .command = cmd, .name = "enforcement.approve", .required_role = .privileged, .description = "Record a one-shot second-human approval for an enforcement request_id", .is_mutation = true, .has_postcondition = true },
        .enforcement_quarantine => .{ .command = cmd, .name = "enforcement.quarantine", .required_role = .privileged, .description = "Quarantine an exact IP/port/protocol flow through Rust PEP (severity-gated, receipt DECISION_QUARANTINE)", .is_mutation = true, .has_postcondition = true },

        // --- metrics/logs domain ---
        .metrics_snapshot => .{ .command = cmd, .name = "metrics.snapshot", .required_role = .read, .description = "Metrics snapshot", .is_mutation = false, .has_postcondition = false },
        .logs_tail => .{ .command = cmd, .name = "logs.tail", .required_role = .read, .description = "Recent log entries", .is_mutation = false, .has_postcondition = false },

        // --- federation domain (read-only; daemon runs standalone, see daemon.zig) ---
        .federation_status => .{ .command = cmd, .name = "federation.status", .required_role = .read, .description = "Federation cluster status", .is_mutation = false, .has_postcondition = false },

        // --- special ---
        .daemon_shutdown => .{ .command = cmd, .name = "daemon.shutdown", .required_role = .privileged, .description = "Shutdown daemon", .is_mutation = true, .has_postcondition = true },
    };
}

// ============================================================
// Command Envelope — the wire format
// ============================================================

pub const Envelope = struct {
    command: Command,
    payload: std.json.Value,
    request_id: u64,
    caller_role: Role,
    protocol_version: u16 = CONTROL_PROTOCOL_VERSION,
    issued_at_ms: i64 = 0,
    nonce: ?[]const u8 = null,
};

// ============================================================
// Structured Result — the response envelope
// ============================================================

pub const Result = struct {
    ok: bool,
    code: []const u8,
    state: []const u8,
    data: ?std.json.Value = null,
    audit_id: u64 = 0,

    pub fn success(data: std.json.Value, audit_id: u64) Result {
        return .{ .ok = true, .code = "OK", .state = "OK", .data = data, .audit_id = audit_id };
    }

    pub fn errorResult(code: []const u8, state: []const u8, message: []const u8) Result {
        return .{ .ok = false, .code = code, .state = state, .data = .{ .object = .{
            .{ "message", .{ .string = message } },
        } } };
    }
};

// ============================================================
// Tests
// ============================================================

test "Command.fromString parses all commands" {
    try std.testing.expectEqual(Command.system_status, Command.fromString("system.status").?);
    try std.testing.expectEqual(Command.runtime_stop, Command.fromString("runtime.stop").?);
    try std.testing.expectEqual(Command.rules_reload, Command.fromString("rules.reload").?);
    try std.testing.expectEqual(Command.events_tail, Command.fromString("events.tail").?);
    try std.testing.expectEqual(Command.queue_stats, Command.fromString("queue.stats").?);
    try std.testing.expectEqual(Command.incidents_list, Command.fromString("incidents.list").?);
    try std.testing.expectEqual(Command.policy_simulate, Command.fromString("policy.simulate").?);
    try std.testing.expectEqual(Command.policy_enable, Command.fromString("policy.enable").?);
    try std.testing.expectEqual(Command.policy_disable, Command.fromString("policy.disable").?);
    try std.testing.expectEqual(Command.policy_reload, Command.fromString("policy.reload").?);
    try std.testing.expectEqual(Command.forensics_export, Command.fromString("forensics.export").?);
    try std.testing.expectEqual(Command.enforcement_status, Command.fromString("enforcement.status").?);
    try std.testing.expectEqual(Command.enforcement_two_person, Command.fromString("enforcement.two_person").?);
    try std.testing.expectEqual(Command.enforcement_quarantine, Command.fromString("enforcement.quarantine").?);
    try std.testing.expectEqual(Command.enforcement_approve, Command.fromString("enforcement.approve").?);
    try std.testing.expectEqual(Command.metrics_snapshot, Command.fromString("metrics.snapshot").?);
    try std.testing.expectEqual(Command.logs_tail, Command.fromString("logs.tail").?);
    try std.testing.expectEqual(Command.federation_status, Command.fromString("federation.status").?);
    try std.testing.expectEqualStrings("federation", Command.federation_status.domain());
    try std.testing.expectEqual(Command.daemon_shutdown, Command.fromString("daemon.shutdown").?);
    // Legacy aliases
    try std.testing.expectEqual(Command.system_status, Command.fromString("status").?);
    try std.testing.expectEqual(Command.system_health, Command.fromString("health.check").?);
    try std.testing.expectEqual(Command.system_version, Command.fromString("version").?);
    // Unknown
    try std.testing.expect(Command.fromString("bogus.command") == null);
}

test "Role authorization hierarchy" {
    try std.testing.expect(Role.read.can(.read));
    try std.testing.expect(!Role.read.can(.operate));
    try std.testing.expect(!Role.read.can(.privileged));
    try std.testing.expect(Role.operate.can(.read));
    try std.testing.expect(Role.operate.can(.operate));
    try std.testing.expect(!Role.operate.can(.privileged));
    try std.testing.expect(Role.privileged.can(.read));
    try std.testing.expect(Role.privileged.can(.operate));
    try std.testing.expect(Role.privileged.can(.privileged));
}

test "contracts: read-only commands have correct role" {
    const c_status = contract(.system_status);
    try std.testing.expectEqual(Role.read, c_status.required_role);
    try std.testing.expect(!c_status.is_mutation);

    const c_reload = contract(.rules_reload);
    // S1-04: reload applies detection content, so it is an elevated action.
    // A local non-elevated user can read status/health; changing what the
    // NIDS detects requires an elevated caller.
    try std.testing.expectEqual(Role.privileged, c_reload.required_role);
    try std.testing.expect(c_reload.is_mutation);

    const c_stop = contract(.runtime_stop);
    try std.testing.expectEqual(Role.privileged, c_stop.required_role);
    try std.testing.expect(c_stop.is_mutation);
}

test "POLICY-MUTATE-001: evidence-verdict verbs are privileged mutations with postconditions" {
    inline for (.{ Command.policy_enable, Command.policy_disable, Command.policy_reload }) |cmd| {
        const c = contract(cmd);
        try std.testing.expectEqual(Role.privileged, c.required_role);
        try std.testing.expect(c.is_mutation);
        try std.testing.expect(c.has_postcondition);
    }
}

test "contracts: every mutation requires an elevated caller (S1-04)" {
    // A local user can open the control pipe (AU read/operate) so status,
    // health and queue reads keep working without elevation. Anything that
    // changes state - detection content included - must not be reachable at
    // that level. This asserts the whole table, not just rules.reload, so a
    // future mutation cannot be added below privileged.
    inline for (std.meta.fields(Command)) |field| {
        const cmd: Command = @enumFromInt(field.value);
        const c = contract(cmd);
        if (c.is_mutation) {
            try std.testing.expectEqual(Role.privileged, c.required_role);
        }
    }
}

test "contracts: federation.status is read-only" {
    const c_fed = contract(.federation_status);
    try std.testing.expectEqual(Role.read, c_fed.required_role);
    try std.testing.expect(!c_fed.is_mutation);
    try std.testing.expect(!c_fed.has_postcondition);
}

test "contracts: XDR surfaces are read-only and never postconditioned" {
    // XDR-WIRE-001 / XDR-005-B: both views are evidence reads. A mutation or
    // postcondition flag here would imply the control plane acts on the host.
    const c_list = contract(.xdr_list);
    try std.testing.expectEqual(Role.read, c_list.required_role);
    try std.testing.expect(!c_list.is_mutation);
    try std.testing.expect(!c_list.has_postcondition);

    const c_verify = contract(.xdr_verify);
    try std.testing.expectEqual(Role.read, c_verify.required_role);
    try std.testing.expect(!c_verify.is_mutation);
    try std.testing.expect(!c_verify.has_postcondition);
    try std.testing.expectEqual(Command.xdr_verify, Command.fromString("xdr.verify").?);
}

test "contracts: two-person commands are privileged mutations" {
    // T3-TWOP-023: the control-plane edge of the two-person rule must stay
    // privileged-gated end to end (protocol contract -> handler role check
    // -> FFI capability bit). A downgrade here would let a reader flip
    // enforcement authorization policy.
    const c_tp = contract(.enforcement_two_person);
    try std.testing.expectEqual(Role.privileged, c_tp.required_role);
    try std.testing.expect(c_tp.is_mutation);
    try std.testing.expect(c_tp.has_postcondition);

    const c_ap = contract(.enforcement_approve);
    try std.testing.expectEqual(Role.privileged, c_ap.required_role);
    try std.testing.expect(c_ap.is_mutation);
    try std.testing.expect(c_ap.has_postcondition);
}
