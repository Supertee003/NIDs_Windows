//! fim_dedup.zig â€” ADR-0012 measurement probe for FIM ingress volume.
//!
//! Probe is measurement-only; BatchCoalescer suppresses only exact native-poll repeats.
//! event. It answers one question per poll batch â€” "how many of the
//! observations in this batch repeat a `(path, kind)` already seen in the
//! same batch?" â€” so the duplicate ratio that gates ADR-0012 can be read
//! from `queue.stats` instead of guessed.
//!
//! Identity is `Wyhash(kind, path_bytes)` plus the path length. A hash
//! collision would count a distinct path as a duplicate (over-count); with
//! 64-bit keys and batches bounded by the ingress buffers (256 KiB
//! minifilter pull, 64 KiB poll) the chance is ~n^2/2^65 and it cannot
//! under-count, so the measured ratio is an upper bound on the duplicates
//! coalescing could remove. That direction is the safe one for a gate: it can
//! never make coalescing look better than it is.
//!
//! A full table stops adding keys (and sets `overflowed`) rather than
//! evicting: an evicted key would re-count a repeat as distinct (under-count)
//! and lose exactly the fact being measured. Callers count overflow and
//! report it, so a truncated measurement is visible, never silent.

const std = @import("std");

pub const Entry = struct {
    hash: u64,
    kind: u32,
    len: u32,
    /// Observed process id, or 0 when the caller has no pid (the
    /// ReadDirectoryChangesW poll path). Part of the identity, so two probes
    /// can answer the two different questions ADR-0012 has to separate:
    /// "how many repeats share path+kind" (pid = 0, the raw redundancy) and
    /// "how many repeats share path+kind+process" (what a coalescer that
    /// preserves attribution could actually remove).
    pid: u32,
    /// Kernel event timestamp (100 ns FILETIME), included in the strict
    /// measurement key. A matching timestamp is only a candidate duplicate
    /// signal: this field alone does not prove callback identity or exclude
    /// timestamp collisions between distinct observations.
    ts: i64,
    occupied: bool = false,
};

pub const Probe = struct {
    entries: []Entry,
    /// Set when the table filled and further keys were not recorded. The
    /// caller must surface this: a full table under-reports duplicates.
    overflowed: bool = false,

    pub fn init(entries: []Entry) Probe {
        return .{ .entries = entries };
    }

    /// Start a new poll batch. The previous batch's keys are dropped, and the
    /// overflow flag is cleared: it describes this batch, not the probe's
    /// lifetime. Leaving it set would report every later batch as truncated
    /// and make the contract that "stats measure what they name" false.
    pub fn beginBatch(self: *Probe) void {
        self.overflowed = false;
        for (self.entries) |*entry| entry.occupied = false;
    }

    /// Record one observation. Returns true when the same key was already
    /// observed in this batch.
    pub fn observe(self: *Probe, path: []const u8, kind: u32, pid: u32, ts: i64) bool {
        if (self.entries.len == 0) {
            self.overflowed = true;
            return false;
        }
        const key: Entry = .{
            .hash = std.hash.Wyhash.hash(kind, path),
            .kind = kind,
            .len = @intCast(@min(path.len, std.math.maxInt(u32))),
            .pid = pid,
            .ts = ts,
        };
        var index: usize = @intCast(probeKeyHash(key) % @as(u64, @intCast(self.entries.len)));
        var probed: usize = 0;
        while (probed < self.entries.len) : (probed += 1) {
            const seen = &self.entries[index];
            if (!seen.occupied) {
                var stored = key;
                stored.occupied = true;
                seen.* = stored;
                return false;
            }
            if (seen.hash == key.hash and seen.kind == key.kind and
                seen.len == key.len and seen.pid == key.pid and seen.ts == key.ts)
            {
                return true;
            }
            index += 1;
            if (index == self.entries.len) index = 0;
        }
        self.overflowed = true;
        return false;
    }
};

fn probeKeyHash(key: Entry) u64 {
    var hasher = std.hash.Wyhash.init(key.hash);
    hasher.update(std.mem.asBytes(&key.kind));
    hasher.update(std.mem.asBytes(&key.len));
    hasher.update(std.mem.asBytes(&key.pid));
    hasher.update(std.mem.asBytes(&key.ts));
    return hasher.final();
}

pub const CoalesceEntry = struct {
    hash: u64 = 0,
    kind: u32 = 0,
    path_offset: u32 = 0,
    path_len: u32 = 0,
    occupied: bool = false,
};

/// Exact, bounded `(path, kind)` coalescing for one native poll batch.
/// Hashes only select a probe sequence; suppression always compares the full
/// path bytes. Capacity exhaustion disables suppression for the rest of the
/// batch so events fail open.
pub const BatchCoalescer = struct {
    entries: []CoalesceEntry,
    path_store: []u8,
    path_bytes_used: usize = 0,
    overflowed: bool = false,

    pub fn init(entries: []CoalesceEntry, path_store: []u8) BatchCoalescer {
        return .{ .entries = entries, .path_store = path_store };
    }

    pub fn beginBatch(self: *BatchCoalescer) void {
        for (self.entries) |*entry| entry.occupied = false;
        self.path_bytes_used = 0;
        self.overflowed = false;
    }

    /// Returns true only for an exact path-and-kind repeat in this batch.
    pub fn observe(self: *BatchCoalescer, path: []const u8, kind: u32) bool {
        if (self.overflowed) return false;
        if (self.entries.len == 0 or path.len > std.math.maxInt(u32)) {
            self.overflowed = true;
            return false;
        }
        if (path.len == 0) return false;

        const hash = std.hash.Wyhash.hash(kind, path);
        var index: usize = @intCast(hash % @as(u64, @intCast(self.entries.len)));
        var probed: usize = 0;
        while (probed < self.entries.len) : (probed += 1) {
            const entry = &self.entries[index];
            if (!entry.occupied) {
                if (path.len > self.path_store.len - self.path_bytes_used) {
                    self.overflowed = true;
                    return false;
                }
                const path_offset = self.path_bytes_used;
                @memcpy(self.path_store[path_offset .. path_offset + path.len], path);
                entry.* = .{
                    .hash = hash,
                    .kind = kind,
                    .path_offset = @intCast(path_offset),
                    .path_len = @intCast(path.len),
                    .occupied = true,
                };
                self.path_bytes_used += path.len;
                return false;
            }
            if (entry.hash == hash and entry.kind == kind and entry.path_len == path.len) {
                const path_offset: usize = entry.path_offset;
                const stored_path = self.path_store[path_offset .. path_offset + entry.path_len];
                if (std.mem.eql(u8, stored_path, path)) return true;
            }
            index += 1;
            if (index == self.entries.len) index = 0;
        }
        self.overflowed = true;
        return false;
    }
};

test "observe finds exact repeats and separates kinds and paths" {
    var store: [8]Entry = undefined;
    var probe = Probe.init(&store);
    probe.beginBatch();

    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\a\\y.tmp", 1, 0, 0));
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 0, 0)); // same path+kind
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 2, 0, 0)); // same path, other kind
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 0, 0));
    try std.testing.expect(!probe.overflowed);
}

test "pid is part of the identity only when the caller supplies one" {
    var store: [8]Entry = undefined;

    // Raw redundancy (what the minifilter loop records for the aggregate
    // probe): pid is passed as 0, so the same path opened twice by two
    // processes is one duplicate.
    var raw = Probe.init(&store);
    raw.beginBatch();
    try std.testing.expect(!raw.observe("C:\\a\\x.tmp", 1, 0, 0));
    try std.testing.expect(raw.observe("C:\\a\\x.tmp", 1, 0, 0));

    // Attribution-preserving redundancy (the second probe): the same two
    // observations are distinct, so coalescing that keeps process identity
    // would remove nothing here.
    var per_pid = Probe.init(&store);
    per_pid.beginBatch();
    try std.testing.expect(!per_pid.observe("C:\\a\\x.tmp", 1, 100, 0));
    try std.testing.expect(!per_pid.observe("C:\\a\\x.tmp", 1, 200, 0));
    try std.testing.expect(per_pid.observe("C:\\a\\x.tmp", 1, 100, 0));
}

test "timestamp participates in the probe key without proving callback identity" {
    var store: [8]Entry = undefined;
    var probe = Probe.init(&store);
    probe.beginBatch();

    // Different timestamp means a different measured key. This test does
    // not claim the timestamps prove distinct opens.
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 100, 1000));
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 100, 2000));
    // Same timestamp is an exact repeated key in the measurement table, not
    // proof that the driver delivered one callback twice.
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 100, 1000));
}

test "beginBatch resets identity between poll batches" {
    var store: [4]Entry = undefined;
    var probe = Probe.init(&store);

    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 0, 0));
    try std.testing.expect(probe.observe("C:\\a\\x.tmp", 1, 0, 0));

    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a\\x.tmp", 1, 0, 0));
}

test "a full table reports overflow instead of evicting keys" {
    var store: [2]Entry = undefined;
    var probe = Probe.init(&store);
    probe.beginBatch();

    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\b", 1, 0, 0));
    try std.testing.expect(!probe.overflowed);
    // Third distinct key cannot be stored: not a duplicate, but visible.
    try std.testing.expect(!probe.observe("C:\\c", 1, 0, 0));
    try std.testing.expect(probe.overflowed);
    // Stored keys are still recognised: eviction would lose this.
    try std.testing.expect(probe.observe("C:\\a", 1, 0, 0));
}

test "beginBatch clears the overflow flag so it describes one batch" {
    var store: [2]Entry = undefined;
    var probe = Probe.init(&store);

    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\b", 1, 0, 0));
    try std.testing.expect(!probe.observe("C:\\c", 1, 0, 0));
    try std.testing.expect(probe.overflowed);

    // A later, small batch is NOT truncated; reporting it as such would make
    // the overflow counter meaningless.
    probe.beginBatch();
    try std.testing.expect(!probe.overflowed);
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(!probe.overflowed);
}

test "an empty table is always overflow" {
    var probe = Probe.init(&[_]Entry{});
    probe.beginBatch();
    try std.testing.expect(!probe.observe("C:\\a", 1, 0, 0));
    try std.testing.expect(probe.overflowed);
}

test "native batch coalescer matches exact path and kind only within one batch" {
    var entries: [8]CoalesceEntry = undefined;
    var path_store: [128]u8 = undefined;
    var coalescer = BatchCoalescer.init(&entries, &path_store);
    coalescer.beginBatch();

    try std.testing.expect(!coalescer.observe("C:\\a\\x.tmp", 1));
    try std.testing.expect(coalescer.observe("C:\\a\\x.tmp", 1));
    try std.testing.expect(!coalescer.observe("C:\\a\\x.tmp", 2));
    try std.testing.expect(!coalescer.observe("C:\\a\\y.tmp", 1));

    coalescer.beginBatch();
    try std.testing.expect(!coalescer.observe("C:\\a\\x.tmp", 1));
    try std.testing.expect(!coalescer.overflowed);
}

test "native batch coalescer checks full path bytes after a hash collision" {
    var entries: [4]CoalesceEntry = undefined;
    var path_store: [32]u8 = undefined;
    var coalescer = BatchCoalescer.init(&entries, &path_store);
    coalescer.beginBatch();

    const first_path = "C:\\a";
    const second_path = "C:\\b";
    const second_hash = std.hash.Wyhash.hash(1, second_path);
    const index: usize = @intCast(second_hash % entries.len);
    @memcpy(path_store[0..first_path.len], first_path);
    coalescer.path_bytes_used = first_path.len;
    coalescer.entries[index] = .{
        .hash = second_hash,
        .kind = 1,
        .path_offset = 0,
        .path_len = first_path.len,
        .occupied = true,
    };

    try std.testing.expect(!coalescer.observe(second_path, 1));
    try std.testing.expect(coalescer.observe(second_path, 1));
}

test "native batch coalescer fails open and reports table or path-store overflow" {
    var entries: [1]CoalesceEntry = undefined;
    var path_store: [4]u8 = undefined;
    var coalescer = BatchCoalescer.init(&entries, &path_store);
    coalescer.beginBatch();

    try std.testing.expect(!coalescer.observe("a", 1));
    try std.testing.expect(!coalescer.observe("b", 1));
    try std.testing.expect(coalescer.overflowed);
    // Once capacity is exhausted, even a repeat is submitted rather than
    // being suppressed based on a partial batch index.
    try std.testing.expect(!coalescer.observe("a", 1));

    var empty_entries: [2]CoalesceEntry = undefined;
    var tiny_store: [1]u8 = undefined;
    var path_overflow = BatchCoalescer.init(&empty_entries, &tiny_store);
    path_overflow.beginBatch();
    try std.testing.expect(!path_overflow.observe("ab", 1));
    try std.testing.expect(path_overflow.overflowed);
}
