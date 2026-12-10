// I05 - Logging & Diagnostics
// AEGIS NIDS v5.0+ â€” Structured logging, runtime metrics, error reporting
//
// Goals:
//   - Zero allocation in hot path
//   - Structured key=value output (JSON when feasible)
//   - Severity filtering at runtime
//   - Optional sink to file/stderr/Windows EventLog/ETW provider

const std = @import("std");
const event = @import("../contract/event.zig");

// ============================================================================
// Log levels â€” mapped 1:1 to EventSeverity
// ============================================================================
pub const Level = enum(u8) {
    trace = 0,
    debug = 1,
    info = 2,
    notice = 3,
    warning = 4,
    @"error" = 5,
    critical = 6,
    alert = 7,
    emergency = 8,

    pub fn toEventSeverity(self: Level) event.EventSeverity {
        return @enumFromInt(@intFromEnum(self));
    }
};

// ============================================================================
// Logger â€” global singleton
// ============================================================================
pub const Logger = struct {
    var min_level: Level = .info;
    var sink: ?Sink = null;
    var mutex: std.Thread.Mutex = .{};
    var drop_count: u64 = 0;

    pub fn setLevel(level: Level) void {
        min_level = level;
    }

    pub fn setSink(s: Sink) void {
        sink = s;
    }

    pub fn getSink() ?Sink {
        return sink;
    }

    pub fn enabled(level: Level) bool {
        return @intFromEnum(level) >= @intFromEnum(min_level);
    }

    pub fn log(level: Level, comptime fmt: []const u8, args: anytype) void {
        if (!enabled(level)) return;
        mutex.lock();
        defer mutex.unlock();
        var buf: [4096]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, fmt, args) catch {
            drop_count += 1;
            return;
        };
        if (sink) |*s| {
            s.write(level, msg) catch {
                drop_count += 1;
            };
        }
    }
};

// ============================================================================
// Sink â€” pluggable output destination
// ============================================================================
pub const Sink = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, level: Level, msg: []const u8) anyerror!void,

    pub fn write(self: *Sink, level: Level, msg: []const u8) !void {
        try self.writeFn(self.ctx, level, msg);
    }
};

var stderr_ctx: u8 = 0;

pub const StderrSink = struct {
    pub fn init() Sink {
        return .{ .ctx = @ptrCast(&stderr_ctx), .writeFn = writeStderr };
    }

    fn writeStderr(_: *anyopaque, level: Level, msg: []const u8) !void {
        const level_str = switch (level) {
            .trace => "TRACE",
            .debug => "DEBUG",
            .info => "INFO",
            .notice => "NOTICE",
            .warning => "WARN",
            .@"error" => "ERROR",
            .critical => "CRIT",
            .alert => "ALERT",
            .emergency => "EMERG",
        };
        const stderr = std.io.getStdErr().writer();
        try stderr.print("[{s}] {s}\n", .{ level_str, msg });
    }
};

// QLOSS-DISK-001: the persisted diagnostic stream had no bound. On the
// production host `logs/aegis-daemon-diagnostic.log` reached 40.9 GB and
// filled the system drive, which is a product defect, not operator misuse:
// a service that writes an unbounded file will eventually exhaust any disk.
// FileSink rotates at a byte or age cap and keeps a bounded generation chain.
// A legacy oversized or stale file is rotated on the first write after a
// restart, so deploying this build alone stops unbounded growth.
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_AGE_S: i64 = 24 * 60 * 60;
pub const DEFAULT_MAX_FILES: usize = 7;

pub const RotationConfig = struct {
    max_bytes: u64 = DEFAULT_MAX_BYTES,
    max_age_s: i64 = DEFAULT_MAX_AGE_S,
    max_files: usize = DEFAULT_MAX_FILES,
};

const ReopenFn = *const fn (path: []const u8) anyerror!std.fs.File;

fn reopenDefault(path: []const u8) !std.fs.File {
    return std.fs.cwd().createFile(path, .{ .truncate = true });
}

pub const FileSink = struct {
    file: std.fs.File,
    /// Owned copy of the path, present only for sinks created by init*.
    /// A null path disables rotation (synthetic/test sinks).
    path: ?[]u8 = null,
    size: u64 = 0,
    rotation: RotationConfig = .{},
    open: bool = true,
    reopen_fn: ReopenFn = reopenDefault,

    pub fn init(path: []const u8) !FileSink {
        return initWithConfig(path, .{});
    }

    pub fn initWithLimit(path: []const u8, max_bytes: u64) !FileSink {
        return initWithConfig(path, .{ .max_bytes = max_bytes });
    }

    pub fn initWithConfig(path: []const u8, rotation: RotationConfig) !FileSink {
        const owned = try std.heap.page_allocator.dupe(u8, path);
        errdefer std.heap.page_allocator.free(owned);
        const f = try std.fs.cwd().createFile(owned, .{ .truncate = false });
        errdefer f.close();
        try f.seekFromEnd(0);
        return .{ .file = f, .path = owned, .size = try f.getEndPos(), .rotation = rotation };
    }

    pub fn deinit(self: *FileSink) void {
        if (self.open) self.file.close();
        if (self.path) |p| {
            std.heap.page_allocator.free(p);
            self.path = null;
        }
    }

    pub fn sink(self: *FileSink) Sink {
        return .{ .ctx = @ptrCast(self), .writeFn = writeFn };
    }

    /// Move the current file through `<path>.N` generations and start a fresh
    /// one. The oldest generation is deleted before shifting, so retention is
    /// bounded even when the active file is already oversized.
    fn rotate(self: *FileSink) !void {
        const p = self.path orelse return;
        if (self.rotation.max_files == 0) return error.InvalidRotationConfig;
        self.file.close();
        self.open = false;
        var oldest_buf: [1024]u8 = undefined;
        const oldest = try std.fmt.bufPrint(&oldest_buf, "{s}.{d}", .{ p, self.rotation.max_files });
        std.fs.cwd().deleteFile(oldest) catch {};
        var i: usize = self.rotation.max_files;
        while (i > 1) : (i -= 1) {
            var from_buf: [1024]u8 = undefined;
            var to_buf: [1024]u8 = undefined;
            const from = try std.fmt.bufPrint(&from_buf, "{s}.{d}", .{ p, i - 1 });
            const to = try std.fmt.bufPrint(&to_buf, "{s}.{d}", .{ p, i });
            std.fs.cwd().rename(from, to) catch {};
        }
        var backup_buf: [1024]u8 = undefined;
        const backup = try std.fmt.bufPrint(&backup_buf, "{s}.1", .{p});
        std.fs.cwd().rename(p, backup) catch {};
        self.file = self.reopen_fn(p) catch |error_value| return error_value;
        self.open = true;
        self.size = 0;
    }

    fn shouldRotateAt(size: u64, modified: i128, now: i128, rotation: RotationConfig) bool {
        if (size >= rotation.max_bytes) return true;
        if (rotation.max_age_s <= 0) return false;
        return now >= modified and now - modified >= rotation.max_age_s;
    }

    fn shouldRotate(self: *const FileSink, incoming_len: usize) bool {
        const p = self.path orelse return false;
        const stat = std.fs.cwd().statFile(p) catch return false;
        const now: i128 = std.time.timestamp();
        const modified = @divTrunc(stat.mtime, std.time.ns_per_s);
        return shouldRotateAt(stat.size + incoming_len, modified, now, self.rotation);
    }

    fn ensureOpen(self: *FileSink) !void {
        if (self.open) return;
        const p = self.path orelse return error.NoPath;
        self.file = try self.reopen_fn(p);
        self.open = true;
        self.size = try self.file.getEndPos();
    }

    fn writeFn(ctx: *anyopaque, level: Level, msg: []const u8) !void {
        const self: *FileSink = @ptrCast(@alignCast(ctx));
        const ts = std.time.timestamp();
        var buf: [4096]u8 = undefined;
        const line = std.fmt.bufPrint(&buf, "{d} [{s}] {s}\n", .{ ts, @tagName(level), msg }) catch return error.MessageTooLong;
        if (self.shouldRotate(line.len)) {
            try self.rotate();
        }
        try self.ensureOpen();
        try self.file.writeAll(line);
        self.size += line.len;
    }
};

// TeeSink — fan one diagnostic line out to two sinks (e.g. stderr + file).
// RB013-LOG: service mode must persist the diagnostic stream, while console
// and lab harnesses keep reading stderr. The tee attempts BOTH branches and
// reports failure only when both fail, so a closed console never suppresses
// a persisted line (and vice versa); the Logger drop counter then reflects
// only lines lost on every branch.
pub const TeeSink = struct {
    first: Sink,
    second: Sink,

    pub fn init(first: Sink, second: Sink) TeeSink {
        return .{ .first = first, .second = second };
    }

    pub fn sink(self: *TeeSink) Sink {
        return .{ .ctx = @ptrCast(self), .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, level: Level, msg: []const u8) !void {
        const self: *TeeSink = @ptrCast(@alignCast(ctx));
        var err_first: ?anyerror = null;
        var err_second: ?anyerror = null;
        self.first.write(level, msg) catch |e| {
            err_first = e;
        };
        self.second.write(level, msg) catch |e| {
            err_second = e;
        };
        if (err_first) |e| {
            if (err_second != null) return e;
        }
    }
};

// ============================================================================
// Macros â€” these are the primary interface
// ============================================================================
pub fn trace(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.trace, fmt, args);
}
pub fn debug(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.debug, fmt, args);
}
pub fn info(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.info, fmt, args);
}
pub fn warn(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.warning, fmt, args);
}
pub fn err(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.@"error", fmt, args);
}
pub fn critical(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.critical, fmt, args);
}
pub fn alert(comptime fmt: []const u8, args: anytype) void {
    Logger.log(.alert, fmt, args);
}

// ============================================================================
// Metrics counter â€” atomic, low-overhead
// ============================================================================
pub const Counter = struct {
    value: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn inc(self: *Counter) void {
        _ = self.value.fetchAdd(1, .monotonic);
    }

    pub fn add(self: *Counter, n: u64) void {
        _ = self.value.fetchAdd(n, .monotonic);
    }

    /// Atomically reserve and return the next one-based sequence value.
    pub fn next(self: *Counter) u64 {
        return self.value.fetchAdd(1, .monotonic) + 1;
    }

    pub fn get(self: *const Counter) u64 {
        return self.value.load(.monotonic);
    }

    pub fn reset(self: *Counter) void {
        self.value.store(0, .monotonic);
    }
};

pub const Gauge = struct {
    value: std.atomic.Value(i64) = std.atomic.Value(i64).init(0),

    pub fn set(self: *Gauge, v: i64) void {
        self.value.store(v, .release);
    }

    pub fn inc(self: *Gauge) void {
        _ = self.value.fetchAdd(1, .monotonic);
    }

    pub fn dec(self: *Gauge) void {
        _ = self.value.fetchSub(1, .monotonic);
    }

    pub fn get(self: *const Gauge) i64 {
        return self.value.load(.acquire);
    }
};

// ============================================================================
// Global metrics registry
// ============================================================================
pub var metrics = struct {
    packets_captured: Counter = .{},
    packets_dropped: Counter = .{},
    events_emitted: Counter = .{},
    events_dropped: Counter = .{},
    flows_active: Gauge = .{},
    signatures_matched: Counter = .{},
    anomalies_detected: Counter = .{},
    blocks_issued: Counter = .{},
    federation_messages: Counter = .{},
    errors: Counter = .{},
}{};

// ============================================================================
// Tests
// ============================================================================
test "Logger filtering" {
    Logger.setLevel(.warning);
    try std.testing.expect(!Logger.enabled(.info));
    try std.testing.expect(Logger.enabled(.warning));
    try std.testing.expect(Logger.enabled(.@"error"));
    Logger.setLevel(.trace);
    try std.testing.expect(Logger.enabled(.trace));
}

test "Counter increments" {
    var c = Counter{};
    c.inc();
    c.inc();
    c.add(10);
    try std.testing.expectEqual(@as(u64, 12), c.get());
    try std.testing.expectEqual(@as(u64, 13), c.next());
    try std.testing.expectEqual(@as(u64, 14), c.next());
    c.reset();
    try std.testing.expectEqual(@as(u64, 0), c.get());
}

test "Gauge set and get" {
    var g = Gauge{};
    g.set(42);
    try std.testing.expectEqual(@as(i64, 42), g.get());
    g.inc();
    try std.testing.expectEqual(@as(i64, 43), g.get());
    g.dec();
    try std.testing.expectEqual(@as(i64, 42), g.get());
}

test "StderrSink does not panic" {
    Logger.setSink(StderrSink.init());
    Logger.setLevel(.trace);
    info("test message {d}", .{42});
}

test "FileSink persists diagnostic lines" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_real = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(tmp_real);
    const path = try std.fs.path.join(alloc, &.{ tmp_real, "probe.log" });
    defer alloc.free(path);
    var fs = try FileSink.init(path);
    defer fs.deinit();
    const prev_sink = Logger.getSink();
    defer Logger.setSink(prev_sink orelse StderrSink.init());
    Logger.setSink(fs.sink());
    info("file sink probe {d}", .{7});
    const data = try tmp.dir.readFileAlloc(alloc, "probe.log", 1 << 16);
    defer alloc.free(data);
    try std.testing.expect(std.mem.indexOf(u8, data, "file sink probe 7") != null);
    try std.testing.expect(std.mem.indexOf(u8, data, "[info]") != null);
}

test "FileSink rotates at the byte cap and keeps one backup" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_real = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(tmp_real);
    const path = try std.fs.path.join(alloc, &.{ tmp_real, "capped.log" });
    defer alloc.free(path);
    var fs = try FileSink.initWithLimit(path, 200);
    defer fs.deinit();
    const prev_sink = Logger.getSink();
    defer Logger.setSink(prev_sink orelse StderrSink.init());
    Logger.setSink(fs.sink());
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        info("capped probe line {d} padding padding", .{i});
    }
    const live = try tmp.dir.statFile("capped.log");
    try std.testing.expect(live.size <= 200);
    const backup = try tmp.dir.statFile("capped.log.1");
    try std.testing.expect(backup.size <= 200);
    const data = try tmp.dir.readFileAlloc(alloc, "capped.log", 1 << 16);
    defer alloc.free(data);
    try std.testing.expect(std.mem.indexOf(u8, data, "capped probe line") != null);
    // Upper bound on total persisted bytes: two caps, not unbounded growth.
    try std.testing.expect(live.size + backup.size <= 400);
}

test "FileSink rotates a legacy oversized file on the first write" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_real = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(tmp_real);
    const path = try std.fs.path.join(alloc, &.{ tmp_real, "legacy.log" });
    defer alloc.free(path);
    {
        const f = try tmp.dir.createFile("legacy.log", .{});
        defer f.close();
        const filler = try alloc.alloc(u8, 1000);
        defer alloc.free(filler);
        @memset(filler, 'x');
        try f.writeAll(filler);
    }
    var fs = try FileSink.initWithLimit(path, 256);
    defer fs.deinit();
    const prev_sink = Logger.getSink();
    defer Logger.setSink(prev_sink orelse StderrSink.init());
    Logger.setSink(fs.sink());
    info("first line after legacy growth", .{});
    const live = try tmp.dir.statFile("legacy.log");
    try std.testing.expect(live.size <= 256);
    const backup = try tmp.dir.statFile("legacy.log.1");
    try std.testing.expectEqual(@as(u64, 1000), backup.size);
}

fn failReopen(_: []const u8) !std.fs.File {
    return error.InjectedReopenFailure;
}

test "FileSink rotation policy triggers on age without waiting" {
    try std.testing.expect(FileSink.shouldRotateAt(10, 100, 101, .{ .max_bytes = 1000, .max_age_s = 1 }));
    try std.testing.expect(!FileSink.shouldRotateAt(10, 100, 100, .{ .max_bytes = 1000, .max_age_s = 1 }));
    try std.testing.expect(FileSink.shouldRotateAt(1000, 100, 100, .{ .max_bytes = 1000, .max_age_s = 86400 }));
}

test "FileSink rotates in order and drops the oldest generation" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "ordered.log" });
    defer alloc.free(path);

    const names = [_][]const u8{ "ordered.log", "ordered.log.1", "ordered.log.2", "ordered.log.3" };
    for (names, 0..) |name, i| {
        const f = try tmp.dir.createFile(name, .{});
        defer f.close();
        try f.writer().print("generation-{d}", .{i});
    }

    var fs = try FileSink.initWithConfig(path, .{ .max_bytes = 1, .max_age_s = 0, .max_files = 3 });
    defer fs.deinit();
    var sink = fs.sink();
    try sink.write(.info, "new-generation");

    const one = try tmp.dir.readFileAlloc(alloc, "ordered.log.1", 128);
    defer alloc.free(one);
    try std.testing.expectEqualStrings("generation-0", one);
    const two = try tmp.dir.readFileAlloc(alloc, "ordered.log.2", 128);
    defer alloc.free(two);
    try std.testing.expectEqualStrings("generation-1", two);
    const three = try tmp.dir.readFileAlloc(alloc, "ordered.log.3", 128);
    defer alloc.free(three);
    try std.testing.expectEqualStrings("generation-2", three);
}

test "FileSink reports reopen failure and recovers on the next write" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(root);
    const path = try std.fs.path.join(alloc, &.{ root, "reopen.log" });
    defer alloc.free(path);
    {
        const f = try tmp.dir.createFile("reopen.log", .{});
        defer f.close();
        try f.writeAll("oversized");
    }

    var fs = try FileSink.initWithConfig(path, .{ .max_bytes = 1, .max_age_s = 0, .max_files = 2 });
    defer fs.deinit();
    fs.reopen_fn = failReopen;
    var sink = fs.sink();
    try std.testing.expectError(error.InjectedReopenFailure, sink.write(.info, "first"));
    try std.testing.expect(!fs.open);

    fs.reopen_fn = reopenDefault;
    try sink.write(.info, "recovered");
    try std.testing.expect(fs.open);
    const data = try tmp.dir.readFileAlloc(alloc, "reopen.log", 4096);
    defer alloc.free(data);
    try std.testing.expect(std.mem.indexOf(u8, data, "recovered") != null);
}

test "TeeSink writes to both branches" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_real = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(tmp_real);
    const path_a = try std.fs.path.join(alloc, &.{ tmp_real, "tee-a.log" });
    defer alloc.free(path_a);
    const path_b = try std.fs.path.join(alloc, &.{ tmp_real, "tee-b.log" });
    defer alloc.free(path_b);
    var sink_a = try FileSink.init(path_a);
    defer sink_a.deinit();
    var sink_b = try FileSink.init(path_b);
    defer sink_b.deinit();
    var tee = TeeSink.init(sink_a.sink(), sink_b.sink());
    const prev_sink = Logger.getSink();
    defer Logger.setSink(prev_sink orelse StderrSink.init());
    Logger.setSink(tee.sink());
    info("tee probe", .{});
    const data_a = try tmp.dir.readFileAlloc(alloc, "tee-a.log", 1 << 16);
    defer alloc.free(data_a);
    const data_b = try tmp.dir.readFileAlloc(alloc, "tee-b.log", 1 << 16);
    defer alloc.free(data_b);
    try std.testing.expect(std.mem.indexOf(u8, data_a, "tee probe") != null);
    try std.testing.expect(std.mem.indexOf(u8, data_b, "tee probe") != null);
}

test "TeeSink survives a failing branch" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_real = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(tmp_real);
    const path = try std.fs.path.join(alloc, &.{ tmp_real, "tee-survivor.log" });
    defer alloc.free(path);
    var live = try FileSink.init(path);
    defer live.deinit();
    // A read-only handle fails every write deterministically; the tee must
    // still deliver the line through the healthy branch.
    const dead = try tmp.dir.createFile("dead.log", .{ .read = true });
    defer dead.close();
    var dead_sink = FileSink{ .file = dead };
    var tee = TeeSink.init(dead_sink.sink(), live.sink());
    const prev_sink = Logger.getSink();
    defer Logger.setSink(prev_sink orelse StderrSink.init());
    Logger.setSink(tee.sink());
    info("tee survivor probe", .{});
    const data = try tmp.dir.readFileAlloc(alloc, "tee-survivor.log", 1 << 16);
    defer alloc.free(data);
    try std.testing.expect(std.mem.indexOf(u8, data, "tee survivor probe") != null);
}
