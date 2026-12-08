// I02 - Canonical Event Schema
// AEGIS NIDS v5.0+ — Fixed-layout IPC event (96 bytes, binary stable)
//
// This struct is the *contract* between capture, detection, policy, forensic,
// and federation. It MUST remain binary-stable across releases.
//
// VER-NS-039 namespace note: EVENT_MAGIC/VERSION here belong to the
// INTERNAL queue event only (magic 0xAE615011, currently v5). They are a
// different namespace from the WIRE canonical event in
// contract/canonical_event.zig (magic "AEG1", v1, v2 with IPv6 tail).
// The magics differ on purpose so the two framings can never be confused,
// and the versions evolve independently — 5-vs-1 is not drift. Never
// compare a version or magic across the two modules.

const std = @import("std");
const builtin = @import("builtin");

pub const EVENT_MAGIC: u32 = 0xAE615011;
pub const EVENT_VERSION: u16 = 5;
pub const EVENT_SIZE: usize = 96;

// Shared Zig source-side sequence. Queue admission allocates the final
// runtime event ID; values already present before the queue are retained only
// as diagnostic source_event_id.
var g_next_event_id: std.atomic.Value(u64) = std.atomic.Value(u64).init(1);

pub fn nextEventId() u64 {
    return g_next_event_id.fetchAdd(1, .monotonic);
}

pub const EventKind = enum(u8) {
    packet_captured = 1,
    flow_created = 2,
    flow_expired = 3,
    flow_teardown = 4,
    arp_seen = 5,
    dns_query = 20,
    dns_response = 21,
    http_request = 22,
    http_response = 23,
    tls_hello = 24,
    tls_certificate = 25,
    smb_negotiate = 26,
    rdp_connect = 27,
    kerberos_asreq = 28,
    kerberos_asrep = 29,
    signature_match = 40,
    anomaly_detected = 41,
    protocol_anomaly = 42,
    correlation_match = 43,
    threat_incident = 44,
    policy_decision = 60,
    action_block = 61,
    action_allow = 62,
    action_rate_limit = 63,
    action_log = 64,
    // QUAR-RCPT-094: confirmed-quarantine event kind. Additive only: existing
    // numeric values are frozen (cross-language forensic readers may map
    // them); new kinds take the next free value, never renumber.
    action_quarantine = 65,
    etw_process_create = 70,
    etw_process_exit = 71,
    etw_image_load = 72,
    etw_file_write = 73,
    etw_registry_set = 74,
    fim_change = 75,
    reg_change = 76,
    injection_detected = 77,
    /// XDR-005-A: one newly observed established TCP endpoint pair from the
    /// Windows owner-PID table. Evidence-only; never a detection identity.
    host_socket_observed = 78,
    federation_heartbeat = 90,
    federation_aggregate = 91,
    federation_leader_change = 92,
    system_start = 100,
    system_shutdown = 101,
    system_error = 102,
    _,
};

pub const EventSeverity = enum(u8) {
    trace = 0,
    debug = 1,
    info = 2,
    notice = 3,
    warning = 4,
    @"error" = 5,
    critical = 6,
    alert = 7,
    emergency = 8,
};

pub const EventFate = enum(u8) {
    unknown = 0,
    observed = 1,
    tracked = 2,
    flagged = 3,
    blocked = 4,
    rate_limited = 5,
    quarantined = 6,
    escalated = 7,
    dropped = 8,
    _,
};

pub const EventSource = enum(u8) {
    capture_npcap = 1,
    capture_etw = 2,
    capture_fim = 3,
    capture_registry = 4,
    capture_pipe_monitor = 5,
    /// XDR-005-A: Windows TCP table observation (GetExtendedTcpTable).
    /// Host evidence, not a network capture and not a detection source.
    capture_host_net = 6,
    detection_sig = 10,
    detection_anom = 11,
    detection_corr = 12,
    /// Python Tier-2 brain findings arriving over the sensor pipe.
    /// Advisory detection input: counted and correlated like any other
    /// sensor event, never a host-effect claim by itself.
    detection_brain = 13,
    policy = 20,
    /// Kernel WFP flow telemetry (EVT-210): the driver ring is a sensor
    /// in its own right, not policy output. Values below 32 stay clear
    /// of every existing bucket, so old readers keep working.
    capture_wfp = 21,
    federation = 30,
    system = 99,
    _,
};

/// GAP-015: human name for a legacy source ordinal. The queue.stats
/// control response labels per-source ingress buckets with these so
/// operators never decode ordinals by hand. Unknown ordinals format
/// as "unknown_<N>" into a caller buffer (never dropped, never null).
pub fn legacySourceName(ordinal: u8, buf: []u8) []const u8 {
    const known: ?[]const u8 = switch (ordinal) {
        1 => "capture_npcap",
        2 => "capture_etw",
        3 => "capture_fim",
        4 => "capture_registry",
        5 => "capture_pipe_monitor",
        6 => "capture_host_net",
        10 => "detection_sig",
        11 => "detection_anom",
        12 => "detection_corr",
        13 => "detection_brain",
        20 => "policy",
        21 => "capture_wfp",
        30 => "federation",
        99 => "system",
        else => null,
    };
    if (known) |name| return name;
    return std.fmt.bufPrint(buf, "unknown_{d}", .{ordinal}) catch "unknown";
}

pub const IpcEvent = extern struct {
    magic: u32,
    version: u16,
    kind: EventKind,
    severity: EventSeverity,
    source: EventSource,
    fate: EventFate,
    flags: u32,
    timestamp_ns: u64,
    event_id: u64,
    trace_id: u64,
    flow_id: u64,
    incident_id: u64,
    detection_id: u64,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    iface: u8,
    rule_id: u32,
    policy_id: u32,
    payload_len: u32,
    payload_hash: u32,

    comptime {
        if (@sizeOf(IpcEvent) != EVENT_SIZE) {
            @compileError("IpcEvent must be exactly 96 bytes");
        }
    }

    pub fn init(kind: EventKind) IpcEvent {
        return .{
            .magic = EVENT_MAGIC,
            .version = EVENT_VERSION,
            .kind = kind,
            .severity = .info,
            .source = .system,
            .fate = .unknown,
            .flags = 0,
            .timestamp_ns = 0,
            .event_id = 0,
            .trace_id = 0,
            .flow_id = 0,
            .incident_id = 0,
            .detection_id = 0,
            .src_ip = 0,
            .dst_ip = 0,
            .src_port = 0,
            .dst_port = 0,
            .protocol = 0,
            .iface = 0,
            .rule_id = 0,
            .policy_id = 0,
            .payload_len = 0,
            .payload_hash = 0,
        };
    }

    pub fn validate(self: *const IpcEvent) bool {
        return self.magic == EVENT_MAGIC and self.version == EVENT_VERSION;
    }

    pub fn now(self: *IpcEvent) void {
        self.timestamp_ns = @intCast(std.time.nanoTimestamp());
    }

    pub fn setPayload(self: *IpcEvent, payload: []const u8) void {
        self.payload_len = @intCast(payload.len);
        self.payload_hash = fnv1a32(payload);
    }

    pub fn isBlocked(self: *const IpcEvent) bool {
        return self.fate == .blocked or self.fate == .quarantined;
    }

    pub fn isThreat(self: *const IpcEvent) bool {
        return @intFromEnum(self.severity) >= @intFromEnum(EventSeverity.alert);
    }
};

pub fn fnv1a32(data: []const u8) u32 {
    var h: u32 = 0x811c9dc5;
    for (data) |b| {
        h ^= b;
        h *%= 0x01000193;
    }
    return h;
}

test "IpcEvent is 96 bytes" {
    try std.testing.expectEqual(@as(usize, 96), @sizeOf(IpcEvent));
}

test "IpcEvent init and validate" {
    var e = IpcEvent.init(.packet_captured);
    try std.testing.expect(e.validate());
    e.now();
    try std.testing.expect(e.timestamp_ns > 0);
}

test "FNV-1a 32-bit known vectors" {
    try std.testing.expectEqual(@as(u32, 0x811c9dc5), fnv1a32(""));
    try std.testing.expectEqual(@as(u32, 0xe40c292c), fnv1a32("a"));
    try std.testing.expectEqual(@as(u32, 0xbf9cf968), fnv1a32("foobar"));
}

test "EventKind round-trip" {
    const k: EventKind = .dns_query;
    const v: u8 = @intFromEnum(k);
    const back: EventKind = @enumFromInt(v);
    try std.testing.expectEqual(k, back);
}

test "legacySourceName covers every named source, formats the rest (GAP-015)" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("capture_etw", legacySourceName(2, &buf));
    try std.testing.expectEqualStrings("capture_fim", legacySourceName(3, &buf));
    try std.testing.expectEqualStrings("capture_registry", legacySourceName(4, &buf));
    try std.testing.expectEqualStrings("capture_host_net", legacySourceName(6, &buf));
    try std.testing.expectEqualStrings("capture_wfp", legacySourceName(21, &buf));
    try std.testing.expectEqualStrings("system", legacySourceName(99, &buf));
    // Pipe-sensor JSON arrives as .system (nids_capture); it must stay
    // distinguishable from ETW/FIM/registry in queue.stats buckets.
    try std.testing.expectEqualStrings("unknown_7", legacySourceName(7, &buf));
    try std.testing.expectEqualStrings("unknown_0", legacySourceName(0, &buf));
}
