//! Bounded exact-key coalescer for FIM event batches.
//!
//! The caller starts a fresh batch for each minifilter pull or native poll.
//! Keys include path, event kind, and process id. A poll source without a pid
//! passes 0. First occurrences are retained; repeats are counted by callers.
//!
//! Hashes select an open-addressed slot only. Equality always compares the
//! full path bytes and metadata, so a hash collision can never suppress a
//! distinct event. When either bounded store fills, the probe fails open for
//! the rest of that batch: it reports overflow and returns false for each
//! remaining observation so callers continue submitting events.

const std = @import("std");

pub const Entry = struct {
    hash: u64 = 0,
    generation: u32 = 0,
    kind: u32 = 0,
    pid: u32 = 0,
    ts: i64 = 0,
    path_offset: usize = 0,
    path_len: usize = 0,
};

fn keyHash(path: []const u8, kind: u32, pid: u32, ts: i64) u64 {
    const metadata_seed = (@as(u64, kind) << 32) ^ @as(u64, pid) ^ @as(u64, @bitCast(ts));
    return std.hash.Wyhash.hash(metadata_seed, path);
}

pub const Probe = struct {
    entries: []Entry,
    path_storage: []u8,
    generation: u32 = 0,
    count: usize = 0,
    path_used: usize = 0,
    overflowed: bool = false,

    pub fn init(entries: []Entry, path_storage: []u8) Probe {
        @memset(entries, std.mem.zeroes(Entry));
        return .{ .entries = entries, .path_storage = path_storage };
    }

    /// Start a batch. Entries are generation-tagged so this does not clear the
    /// whole hash table on every 500 ms poll/pull.
    pub fn beginBatch(self: *Probe) void {
        if (self.generation == std.math.maxInt(u32)) {
            @memset(self.entries, std.mem.zeroes(Entry));
            self.generation = 1;
        } else {
            self.generation += 1;
        }
        self.count = 0;
        self.path_used = 0;
        self.overflowed = false;
    }

    /// Record one observation. Returns true only for an exact repeat in this
    /// batch. Overflow is fail-open: after it occurs, no further row is
    /// suppressed until the next batch.
    pub fn observe(self: *Probe, path: []const u8, kind: u32, pid: u32, ts: i64) bool {
        if (self.generation == 0 or self.entries.len == 0 or path.len == 0) {
            self.overflowed = true;
            return false;
        }
        if (self.overflowed) return false;

        const hash = keyHash(path, kind, pid, ts);
        var slot = @as(usize, @intCast(hash % self.entries.len));
        var probes: usize = 0;
        while (probes < self.entries.len) : (probes += 1) {
            const entry = &self.entries[slot];
            if (entry.generation != self.generation) break;

            if (entry.hash == hash and entry.kind == kind and entry.pid == pid and entry.ts == ts and
                entry.path_len == path.len and
                std.mem.eql(u8, path, self.path_storage[entry.path_offset .. entry.path_offset + entry.path_len]))
            {
                return true;
            }
            slot = (slot + 1) % self.entries.len;
        }

        if (probes == self.entries.len or path.len > self.path_storage.len - self.path_used) {
            self.overflowed = true;
            return false;
        }

        @memcpy(self.path_storage[self.path_used .. self.path_used + path.len], path);
        self.entries[slot] = .{
            .hash = hash,
            .generation = self.generation,
            .kind = kind,
            .pid = pid,
            .ts = ts,
            .path_offset = self.path_used,
            .path_len = path.len,
        };
        self.path_used += path.len;
        self.count += 1;
        return false;
    }
};

test "coalescer recognizes exact repeats and separates path and kind" {
    var entries: [8]Entry = undefined;
    var paths: [128]u8 = undefined;
    var probe = Probe.init(&entries, &paths);
    probe.beginBatch();

    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\a\\y.tmp", 1, 0, 0));
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 2, 0, 0));
    try std.testing.expectEqual(@as(usize, 3), probe.count);
    try std.testing.expect(!probe.overflowed);
}

test "process id is part of the key so a coalescer preserves actor attribution" {
    var entries: [8]Entry = undefined;
    var paths: [128]u8 = undefined;
    var probe = Probe.init(&entries, &paths);
    probe.beginBatch();

    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 100, 0));
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 200, 0));
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 100, 0));
}

test "timestamp can distinguish otherwise identical observations when requested" {
    var entries: [8]Entry = undefined;
    var paths: [128]u8 = undefined;
    var probe = Probe.init(&entries, &paths);
    probe.beginBatch();

    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 100, 1000));
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 100, 2000));
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 100, 1000));
}

test "batch boundary resets keys and path storage" {
    var entries: [4]Entry = undefined;
    var paths: [16]u8 = undefined;
    var probe = Probe.init(&entries, &paths);

    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(probe.observe("C:\\a", 1, 0, 0));
    probe.beginBatch();
    try std.testing.expect(!probe.overflowed);
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
}

test "hash collision cannot suppress a different exact path" {
    var entries: [1]Entry = undefined;
    var paths: [32]u8 = undefined;
    var probe = Probe.init(&entries, &paths);
    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a", 1, 7, 0));

    // Force the stored key to share the second path's hash. Exact byte
    // equality must still reject it as a duplicate.
    entries[0].hash = keyHash("C:\\b", 1, 7, 0);
    try std.testing.expect(!probe.observe("C:\\b", 1, 7, 0));
    try std.testing.expect(probe.overflowed); // one slot was occupied, fail-open
}

test "full table and path storage overflow fail open for the rest of a batch" {
    var entries: [2]Entry = undefined;
    var paths: [8]u8 = undefined;
    var probe = Probe.init(&entries, &paths);
    probe.beginBatch();

    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\b", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\c", 1, 0, 0));
    try std.testing.expect(probe.overflowed);
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));

    var path_entries: [4]Entry = undefined;
    var tiny_paths: [2]u8 = undefined;
    var path_probe = Probe.init(&path_entries, &tiny_paths);
    path_probe.beginBatch();
    try std.testing.expect(!path_probe.observe("long", 1, 0, 0));
    try std.testing.expect(path_probe.overflowed);
    try std.testing.expect(!path_probe.observe("x", 1, 0, 0));
}

test "empty path fails open and reports overflow" {
    var entries: [4]Entry = undefined;
    var paths: [16]u8 = undefined;
    var probe = Probe.init(&entries, &paths);
    probe.beginBatch();
    try std.testing.expect(!probe.observe("", 1, 0, 0));
    try std.testing.expect(probe.overflowed);
}

test "zero-capacity table fails open" {
    var probe = Probe.init(&[_]Entry{}, &[_]u8{});
    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(probe.overflowed);
}
