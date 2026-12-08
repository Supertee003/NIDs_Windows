//! Windows Data Plane adapter threads (PATCH-20, Phase 3).
//!
//! Extracted from main.zig. Each adapter runs on its own thread and pushes
//! real Windows telemetry (ETW kernel events, file-integrity changes,
//! registry changes) into the pipeline queue.

const std = @import("std");
const builtin = @import("builtin");
const event = @import("../contract/event.zig");
const diag = @import("../core/diagnostics.zig");
const etw = @import("../windows/etw_realtime.zig");
const fim_mod = @import("../windows/fim.zig");
const reg_mon = @import("../windows/registry_monitor.zig");
const host_net = @import("../windows/host_net.zig");
const state = @import("runtime_state.zig");
const queue = @import("event_queue.zig");
const fim_dedup = @import("fim_dedup.zig");

/// GAP-015 G3: ETW composition accounting. The 4096→16k queue plus tail
/// fixes did not survive storm load (687k ETW drops in one storm), so the
/// next slice needs measured composition, not guesses. One counter per
/// kept class plus unmapped drops; no allocator, no mutex, monotonic.
/// Read by queue.stats; never read by any push/drop decision.
pub const EtwClasses = struct {
    process_start: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// Counts only NameCreate records that reached the queue. The duplicate
    /// copies suppressed by ETW-FILE-DEDUPE-001 are counted separately in
    /// `name_create_deduped`, so observed total = sum, never a silent gap.
    file_name_create: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    name_create_deduped: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    file_name_delete: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// QLOSS-ETW-DELFILTER-001 (ADR-0014 option A): deletes dropped at the
    /// source because their path is one no kernel-file rule can act on. A mass
    /// delete that matters still passes (see shouldAdmitEtwWrite), so the match
    /// set is unchanged -- only rows that could never carry a rule id go away,
    /// and this counter keeps that reduction visible instead of looking like
    /// lost throughput.
    name_delete_filtered: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// One per closed delete-aggregate window: the record that keeps a mass
    /// delete visible downstream after its rows were filtered.
    delete_aggregate_events: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    file_write: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// Writes filtered at the source because their path is not one the rule
    /// set can act on (see shouldAdmitEtwWrite). Counted so the reduction is
    /// visible on queue.stats instead of looking like lost throughput.
    file_write_filtered: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    reg_create: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    reg_set: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    dropped_unmapped: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};
pub var g_etw_classes = EtwClasses{};
/// Deliberate storm shed (see shouldShedWrite): counted apart from
/// queue-full drops so operators can tell policy from overflow.
pub var g_shed_overload: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// Keep ETW provider families on their own bounded queue ingress lanes. The
/// queue applies source quotas before the downstream rule layer is selected.
fn sourceForEtwProvider(provider_guid: *const [16]u8) event.EventSource {
    if (std.mem.eql(u8, provider_guid, &etw.KERNEL_REGISTRY_GUID.guid)) {
        return .capture_registry;
    }
    if (std.mem.eql(u8, provider_guid, &etw.KERNEL_FILE_GUID.guid)) {
        return .capture_fim;
    }
    return .capture_etw;
}

/// GAP-015 G4.1: first-write exemption. Storm shed must never blind a
/// file the pipeline has never seen (new DLL drop amid a write storm is
/// exactly the attacker-relevant case): the first sighting of a payload
/// passes even at depth, repeats shed. Bounded 4096-hash FIFO ring plus
/// a 200-token / 100-per-second bucket so distinct-path floods cannot
/// launder themselves through the exemption either. State is plain
/// statics: the native layer invokes this callback serialized under its
/// critical section, so no two exemptions interleave.
pub const SHED_SEEN_SIZE: usize = 4096;
pub const SHED_BUCKET_CAP: f64 = 200.0;
pub const SHED_REFILL_PER_S: f64 = 100.0;
var g_shed_seen: [SHED_SEEN_SIZE]u64 = [_]u64{0} ** SHED_SEEN_SIZE;
var g_shed_seen_idx: usize = 0;
var g_shed_tokens: f64 = SHED_BUCKET_CAP;
var g_shed_last_ms: i64 = 0;
pub var g_shed_exempted: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

pub fn fnv1a64(bytes: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (bytes) |b| {
        h ^= b;
        h *%= 0x100000001b3;
    }
    return h;
}

/// Refill overdue tokens (pure math on explicit state, tested).
pub fn shedRefill(tokens: f64, cap: f64, rate_per_s: f64, elapsed_ms: i64) f64 {
    if (elapsed_ms <= 0) return tokens;
    const add = @as(f64, @floatFromInt(elapsed_ms)) / 1000.0 * rate_per_s;
    return @min(cap, tokens + add);
}

/// Full exemption decision: first sighting spends one token and passes;
/// repeats, or an empty bucket, shed. Returns true when the caller must
/// push despite the storm.
pub fn tryExempt(payload: []const u8, now_ms: i64) bool {
    g_shed_tokens = shedRefill(g_shed_tokens, SHED_BUCKET_CAP, SHED_REFILL_PER_S, now_ms - g_shed_last_ms);
    g_shed_last_ms = now_ms;
    if (g_shed_tokens < 1.0) return false;
    const h = fnv1a64(payload);
    for (g_shed_seen) |seen| {
        if (seen == h) return false;
    }
    g_shed_seen[g_shed_seen_idx % SHED_SEEN_SIZE] = h;
    g_shed_seen_idx +%= 1;
    g_shed_tokens -= 1.0;
    _ = g_shed_exempted.fetchAdd(1, .monotonic);
    return true;
}

/// GAP-015 G3/G4: shed storm classes only once the queue is 3/4 full.
/// G3 covered File-Write (per-write IRP firehose); G4 adds NameDelete
/// (400/s of deletions the FIM watcher duplicates anyway, near-worthless
/// for R1001/R1004). NameCreate still catches every new file (R1004's
/// new-DLL signal) and overwrites resume after the storm. Pure: depth in,
/// decision out.
pub fn shouldShedWrite(depth: u64) bool {
    return depth >= queue.PIPELINE_QUEUE_SIZE * 3 / 4;
}

/// QLOSS-ETW-PRIORITY-001: reserve the last ETW_SHARE_MARGIN slots of this
/// source's QLOSS share for the classes that carry detection signal.
///
/// The global 3/4 storm line is not enough on this host: ETW can reach its
/// own SOURCE_OCCUPANCY_CAP while the queue is still below 3/4 full, so a
/// file-write burst is refused by the per-source share instead of the storm
/// policy. The live 2026-11-11 soak showed exactly that shape — 145,915
/// `capture_etw/fim_change` rows and 2,302 `capture_etw/reg_change` rows
/// counted as `source_quota_shed`, with `shed_overload = 0`. Losing a
/// registry write to a file-write burst is the wrong priority: Write and
/// NameDelete are the classes the storm policy already declares sheddable,
/// while ProcessStart / Registry Create/Set are not.
///
/// So the low-value classes now shed when EITHER the queue is 3/4 full OR
/// this source is within ETW_SHARE_MARGIN of its own cap. The first-sighting
/// exemption still applies, so a new file's content is evaluated once. This
/// does not claim zero loss: it makes the loss policy explicit and keeps the
/// signal-bearing classes reachable.
pub const ETW_SHARE_MARGIN: u64 = 256;

pub fn etwSharePressure(depth: u64, routed_lane_occupancy: u64) bool {
    return shouldShedWrite(depth) or
        routed_lane_occupancy +| ETW_SHARE_MARGIN >= queue.SOURCE_OCCUPANCY_CAP;
}

/// QLOSS-ETW-PACE-001: the ETW lane gets the same bounded back-pressure the
/// minifilter already has (PACE-MF-001). The asymmetry was deliberate — lose a
/// file write, keep a registry write — but it left every other burst class with
/// no release valve: the lane simply filled its fair share and
/// `source_quota_shed` spent loss budget directly (QLOSS-ETW-CAP-001 measured
/// 3,057 rows from one startup burst, leaving 443 of a 3,500 budget).
///
/// The ETW session buffers behind this consumer, so a bounded pause converts a
/// refused push into back-pressure. The bound is the same 5 ms as the minifilter
/// loop: a stuck consumer must still end in a counted outcome, never in a hung
/// ProcessTrace thread.
///
/// This is only acceptable as a pair. Pacing can move loss INSIDE the provider,
/// which would be the silent-loss class this project treats as stop-the-line, so
/// the native session's `events_lost` is queried once a second by `etwThread`
/// and published as `etw.events_lost`. Without that counter the pause would be
/// an unmeasured trade; with it, the trade is observable in queue.stats.
pub const ETW_PACE_MARGIN: u64 = 256;
pub const ETW_PACE_MAX_WAITS_MS: u32 = 5;

/// Pure gate: wait while routed queue lanes are within `margin` of their cap.
/// Saturating add so a counter near max cannot wrap into "no pressure".
pub fn shouldPaceEtw(occupancy: u64, cap: u64, margin: u64) bool {
    return occupancy +| margin >= cap;
}

/// The ETW session contains three provider families, routed to semantic
/// EventSource lanes. FIM and registry lanes are shared with other producers,
/// so pacing observes aggregate occupancy of those routed lanes rather than
/// producer-specific counts.
pub fn etwRoutedLaneOccupancy(process: u64, file: u64, registry: u64) u64 {
    return process +| file +| registry;
}

fn currentEtwRoutedLaneOccupancy() u64 {
    return etwRoutedLaneOccupancy(
        queue.sourceOccupancy(.capture_etw),
        queue.sourceOccupancy(.capture_fim),
        queue.sourceOccupancy(.capture_registry),
    );
}

/// Bounded waits taken instead of a refused push. A wait is not a loss; it is
/// published so a lane that is permanently at its share is visible.
pub var g_etw_pace_waits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

fn paceEtwShare() void {
    var waits: u32 = 0;
    while (waits < ETW_PACE_MAX_WAITS_MS and
        !state.g_stop_requested.load(.acquire) and
        shouldPaceEtw(currentEtwRoutedLaneOccupancy(), queue.SOURCE_OCCUPANCY_CAP, ETW_PACE_MARGIN))
    {
        std.time.sleep(1 * std.time.ns_per_ms);
        waits += 1;
    }
}

/// True for Kernel-File Write (Id 0x10) and NameDelete (Id 0x0B) only.
/// The classifier owns the opcode mapping; this predicate mirrors its
/// arms and the parity test below fails if the two ever disagree.
fn isStormSheddable(provider_guid: *const [16]u8, event_id: u16) bool {
    if (!std.mem.eql(u8, provider_guid, &etw.KERNEL_FILE_GUID.guid)) return false;
    return event_id == 0x10 or event_id == 0x0B;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        var j: usize = 0;
        while (j < needle.len and
            std.ascii.toLower(haystack[i + j]) == needle[j]) : (j += 1)
        {}
        if (j == needle.len) return true;
    }
    return false;
}

/// QLOSS-ETW-WRITEFILTER-001: a generic file write is not actionable by the
/// current rule set. R1001/R1004 are System32 paths, R1005 is the hosts file
/// under System32\drivers\etc (all covered by `isCriticalPath`), R1003 is the
/// Startup folder, and R1002 is a create/rename signal the minifilter already
/// emits. The 2026-11-11/12 30.8 h window showed 8.85 M ETW file writes, of
/// which 446 k were policy-shed and 1,394 registry rows were quota-dropped
/// while the write lane held the ETW share. Filtering the non-actionable
/// writes at the source removes that pressure without deleting a path any
/// current rule matches; the drop is counted (`file_write_filtered`), never
/// silent.
///
/// A write with no decoded path is filtered: 2026-11-12 showed
/// `file_write_filtered=0` with 186 k writes in 16 min, i.e. the live Write
/// event's `FileName` is not reaching `file_path`. A write with no path cannot
/// match R1001/R1003/R1004/R1005, so admitting it is pure queue pressure. The
/// callback still checks the raw TLV payload for a protected path, so a
/// decoder regression cannot black out a System32 write that is present in the
/// bytes.
/// True when a file path is one the kernel-file rule set can act on. Despite the
/// name it is the path-admission question for every Kernel-File name event: the
/// write filter (QLOSS-ETW-WRITEFILTER-001) and the delete filter
/// (QLOSS-ETW-DELFILTER-001) both ask it, so the two lanes cannot drift apart.
pub fn shouldAdmitEtwWrite(path: []const u8) bool {
    if (path.len == 0) return false;
    if (queue.isCriticalPath(path)) return true;
    // ETW FileName may be an NT device path (`\Device\HarddiskVolume3\...`)
    // rather than `C:\...`; match the protected trees anywhere in the path so
    // a drive-letter assumption cannot filter the System32 writes R1001/R1004
    // depend on.
    if (containsIgnoreCase(path, "\\windows\\system32\\")) return true;
    if (containsIgnoreCase(path, "\\windows\\syswow64\\")) return true;
    if (containsIgnoreCase(path, "\\startup\\")) return true;
    return false;
}

/// True when a path matches a pattern in the kernel-file rule layer -- the
/// question the delete filter must ask to leave the match set unchanged
/// (ADR-0014 option A: only rows that could never carry a rule id go away).
///
/// Fail-open on purpose: before the layered automaton is installed (startup) or
/// when the reload lock is busy, the caller keeps the row. Dropping a row we
/// could not evaluate would trade coverage for throughput, which is the trade
/// this filter must not make.
pub fn pathMatchesKernelFileRule(path: []const u8) bool {
    if (path.len == 0) return false;
    if (!state.g_ac_mutex.tryLock()) return true;
    defer state.g_ac_mutex.unlock();
    const ac = state.g_layer_ac[@intFromEnum(state.RuleLayer.kernel_file)] orelse return true;
    return ac.matchFirst(path) != null;
}

/// Scan the raw TLV payload for a protected **file path** (kind 3 only).
/// Used when the structured `FileName` decode is empty: the bytes are still
/// the evidence of record. Only the FileName TLV is inspected — scanning the
/// whole blob would match the writing process's `ImageName`
/// (`C:\Windows\System32\svchost.exe`) and admit every write a system process
/// makes.
pub fn payloadFileHasCriticalPath(payload: []const u8) bool {
    if (payload.len < 4) return false;
    // "AEGT" little-endian
    if (payload[0] != 0x41 or payload[1] != 0x45 or
        payload[2] != 0x47 or payload[3] != 0x54) return false;
    var off: usize = 4;
    while (off + 4 <= payload.len) {
        const kind: u16 = @as(u16, payload[off]) | (@as(u16, payload[off + 1]) << 8);
        const len: u16 = @as(u16, payload[off + 2]) | (@as(u16, payload[off + 3]) << 8);
        off += 4;
        if (off + len > payload.len) return false;
        if (kind == 3) {
            const path = payload[off .. off + len];
            if (containsIgnoreCase(path, "\\windows\\system32\\")) return true;
            if (containsIgnoreCase(path, "\\windows\\syswow64\\")) return true;
            if (containsIgnoreCase(path, "\\startup\\")) return true;
            return false;
        }
        off += len;
    }
    return false;
}

fn writeU16Le(buf: []u8, off: usize, value: u16) void {
    buf[off] = @intCast(value & 0xff);
    buf[off + 1] = @intCast(value >> 8);
}

/// ETW-FILE-DEDUPE-001 (issue #29): the Kernel-File `NameCreate` record
/// (opcode 0x0A) describes the same file open the minifilter already reports
/// as `capture_fim` (one record per IRP_MJ_CREATE completion). While the
/// kernel lane is connected, the ETW copy is duplicate work that buys no
/// detection signal, and it was the largest single class inside the measured
/// 4,008 op-sets/s burst drop. Suppression is deliberately conditional:
///
///   * it is off unless `runtime_state.g_minifilter_state == .ok`, so a host
///     without the driver keeps full ETW file coverage;
///   * it is re-evaluated per record, so a minifilter disconnect restores the
///     ETW lane immediately rather than at the next daemon restart;
///   * `AEGIS_ETW_NAME_DEDUPE=0` is the operator kill switch (default on);
///   * only 0x0A is suppressed. NameDelete (0x0B) and Write (0x10) are
///     information the minifilter does not emit and must never be deduped.
pub var g_etw_name_dedupe: std.atomic.Value(bool) = std.atomic.Value(bool).init(true);

/// Parse the `AEGIS_ETW_NAME_DEDUPE` value. `null` (unset) keeps the default.
/// Only the literal "0" disables; every other value keeps the dedupe on, so a
/// typo can never silently remove a telemetry lane.
pub fn parseNameDedupeEnv(value: ?[]const u8) bool {
    const raw = value orelse return true;
    return !std.mem.eql(u8, raw, "0");
}

fn etwNameDedupeEnabledFromEnv() bool {
    const raw = std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_ETW_NAME_DEDUPE") catch
        return true;
    defer std.heap.page_allocator.free(raw);
    return parseNameDedupeEnv(raw);
}

/// True when this record is the duplicate NameCreate the minifilter already
/// covers. Pure so the gate is testable without an ETW session.
pub fn shouldDedupeNameCreate(
    provider_guid: *const [16]u8,
    event_id: u16,
    minifilter_ok: bool,
    enabled: bool,
) bool {
    if (!enabled or !minifilter_ok) return false;
    if (!std.mem.eql(u8, provider_guid, &etw.KERNEL_FILE_GUID.guid)) return false;
    return event_id == 0x0A;
}

/// ETW thread: receives Windows kernel events via ETW session.
/// Converts EtwEventRecord to IpcEvent and pushes to pipeline.
pub fn etwThread(source: *etw.EtwSource) void {
    diag.info("ETW thread starting", .{});
    if (builtin.os.tag != .windows) {
        diag.info("ETW: non-Windows platform, skipping", .{});
        return;
    }
    // Start ETW with kernel process provider
    g_etw_name_dedupe.store(etwNameDedupeEnabledFromEnv(), .release);
    diag.info("ETW NameCreate dedupe: {s} (minifilter-gated)", .{
        if (g_etw_name_dedupe.load(.acquire)) "on" else "off (AEGIS_ETW_NAME_DEDUPE=0)",
    });
    const providers = [_][16]u8{
        etw.PROVIDER_KERNEL_PROCESS,
        etw.PROVIDER_KERNEL_FILE,
        etw.PROVIDER_KERNEL_REGISTRY,
    };
    source.start(&providers) catch |err| {
        diag.warn("ETW start failed: {} — ETW disabled", .{err});
        state.markWorkerFailure(.etw);
        return;
    };
    defer source.stop() catch |err| {
        diag.err("ETW stop failed: {}", .{err});
        state.markWorkerFailure(.etw);
    };

    // Set callback to push ETW events into pipeline
    source.setCallback(etwCallback) catch |err| {
        diag.warn("ETW setCallback failed: {}", .{err});
        state.markWorkerFailure(.etw);
        return;
    };
    state.g_etw_ready.store(true, .release);
    defer state.g_etw_ready.store(false, .release);

    // ETW runs on its own thread via ProcessTrace; just keep alive.
    // WD-BEAT-049: 100ms cadence, well under the 5s watchdog timeout.
    // QLOSS-ETW-PACE-001: the same loop samples the session's own loss
    // accounting once a second, so a paused consumer that overflows the
    // provider's buffers shows up as `etw.events_lost` instead of vanishing.
    var ticks: u32 = 0;
    while (!state.g_stop_requested.load(.acquire) and source.running.load(.acquire)) {
        state.g_wd.beatLazy(&state.g_wd_etw_slot, .host_telemetry, "etw");
        flushDeleteAggregate(std.time.milliTimestamp());
        if (ticks % 10 == 0) {
            if (etw.querySessionStats()) |s| {
                etw.g_etw_events_lost.store(s.events_lost, .monotonic);
                etw.g_etw_realtime_buffers_lost.store(s.realtime_buffers_lost, .monotonic);
                etw.g_etw_free_buffers.store(s.free_buffers, .monotonic);
            }
        }
        ticks +%= 1;
        std.time.sleep(100 * std.time.ns_per_ms);
    }
    diag.info("ETW thread stopped", .{});
}


// ── QLOSS-ETW-DELAGG-001 (ADR-0014 option A, aggregate half) ────────────────
/// A mass delete must stay visible as ONE record instead of vanishing when its
/// rows are filtered. Filtered deletes fold into a per-window aggregate carrying
/// the count, the top-N path prefixes and one sample path -- exactly what the ADR
/// asks a mass delete to look like downstream.
pub const DELETE_AGG_WINDOW_MS: i64 = 10_000;
const DELETE_AGG_TOPN: usize = 4;
const DELETE_PREFIX_BYTES: usize = 72;
const DELETE_SAMPLE_BYTES: usize = 160;

const DeleteAggregate = struct {
    const Prefix = struct {
        buf: [DELETE_PREFIX_BYTES]u8 = undefined,
        len: usize = 0,
        count: u32 = 0,
    };

    mutex: std.Thread.Mutex = .{},
    window_start_ms: i64 = 0,
    count: u64 = 0,
    prefixes: [DELETE_AGG_TOPN]Prefix = [_]Prefix{.{}} ** DELETE_AGG_TOPN,
    sample: [DELETE_SAMPLE_BYTES]u8 = undefined,
    sample_len: usize = 0,

    /// First three path segments: a mass delete is summarised by tree, never by
    /// every file name. Bounded by DELETE_PREFIX_BYTES so this cannot allocate.
    fn prefixOf(path: []const u8) []const u8 {
        var cuts: usize = 0;
        var i: usize = 0;
        while (i < path.len and i < DELETE_PREFIX_BYTES) : (i += 1) {
            if (path[i] == 92 or path[i] == '/') { // 92 = '\' without a char literal
                // A leading separator is not a segment boundary: without this
                // a device path summarises to its volume, not its tree.
                if (i == 0) continue;
                cuts += 1;
                if (cuts == 3) return path[0..i];
            }
        }
        return path[0..@min(path.len, DELETE_PREFIX_BYTES)];
    }

    fn record(self: *DeleteAggregate, path: []const u8, now_ms: i64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.window_start_ms == 0) self.window_start_ms = now_ms;
        self.count += 1;
        if (self.sample_len == 0 and path.len > 0) {
            const n = @min(path.len, DELETE_SAMPLE_BYTES);
            @memcpy(self.sample[0..n], path[0..n]);
            self.sample_len = n;
        }
        const key = prefixOf(path);
        if (key.len == 0) return;
        for (&self.prefixes) |*slot| {
            if (slot.len == key.len and std.mem.eql(u8, slot.buf[0..slot.len], key)) {
                slot.count += 1;
                return;
            }
        }
        for (&self.prefixes) |*slot| {
            if (slot.len == 0) {
                @memcpy(slot.buf[0..key.len], key);
                slot.len = key.len;
                slot.count = 1;
                return;
            }
        }
        // All slots taken and every one differs: the window count still records
        // the volume and the top-N stays what it is. No allocation, no growth.
    }

    /// Format and reset the window when it is due. Returns the payload bytes or
    /// null when the window is not due or is empty.
    fn formatDue(self: *DeleteAggregate, now_ms: i64, buf: []u8) ?[]const u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.count == 0) return null;
        if (now_ms - self.window_start_ms < DELETE_AGG_WINDOW_MS) return null;
        const folded = self.count;
        var stream = std.io.fixedBufferStream(buf);
        const w = stream.writer();
        w.print("delete-aggregate window_ms={} count={} top=", .{ DELETE_AGG_WINDOW_MS, folded }) catch {
            self.resetLocked(now_ms);
            return null;
        };
        var first = true;
        for (self.prefixes) |slot| {
            if (slot.len == 0) continue;
            if (!first) w.writeByte(',') catch break;
            first = false;
            w.print("{s}:{}", .{ slot.buf[0..slot.len], slot.count }) catch break;
        }
        if (self.sample_len > 0) w.print(" sample={s}", .{self.sample[0..self.sample_len]}) catch {};
        const len = stream.pos;
        self.resetLocked(now_ms);
        return buf[0..len];
    }

    fn resetLocked(self: *DeleteAggregate, now_ms: i64) void {
        self.count = 0;
        self.window_start_ms = now_ms;
        self.sample_len = 0;
        for (&self.prefixes) |*slot| {
            slot.len = 0;
            slot.count = 0;
        }
    }
};

var g_delete_agg = DeleteAggregate{};

/// Close the delete-aggregate window if it is due and push the single record.
/// Called from the ETW callback and from the keepalive loop, so a window closes
/// even when the storm stops mid-window.
fn flushDeleteAggregate(now_ms: i64) void {
    var buf: [512]u8 = undefined;
    const payload = g_delete_agg.formatDue(now_ms, &buf) orelse return;
    var ev = event.IpcEvent.init(.fim_change);
    ev.source = .capture_fim;
    ev.timestamp_ns = @intCast(std.time.nanoTimestamp());
    ev.event_id = diag.metrics.events_emitted.next();
    ev.setPayload(payload);
    _ = queue.pushEvent(ev, payload);
    _ = g_etw_classes.delete_aggregate_events.fetchAdd(1, .monotonic);
}

/// ETW callback: converts ETW event record to IpcEvent and pushes to pipeline.
fn etwCallback(ctx: *anyopaque, rec: *const etw.EtwEventRecord, ext_data: []const u8) void {
    _ = ctx;
    flushDeleteAggregate(std.time.milliTimestamp());
    var ev = event.IpcEvent.init(.etw_process_create);
    ev.source = sourceForEtwProvider(&rec.provider_guid);
    ev.timestamp_ns = @intCast(rec.timestamp_ns);
    // Provider event_id is local to the ETW provider. Reserve a monotonic
    // AEGIS event identity separately for downstream trace/forensic joins.
    ev.event_id = diag.metrics.events_emitted.next();

    // ETW-FILE-DEDUPE-001 (#29): drop the Kernel-File NameCreate copy while the
    // kernel minifilter lane is connected — same file open, already in
    // `capture_fim`. The check is per record so the lane self-restores when the
    // minifilter disconnects. Counted, never silent.
    if (shouldDedupeNameCreate(
        &rec.provider_guid,
        rec.event_id,
        state.g_minifilter_state.load(.acquire) == @intFromEnum(state.MinifilterState.ok),
        g_etw_name_dedupe.load(.acquire),
    )) {
        _ = g_etw_classes.name_create_deduped.fetchAdd(1, .monotonic);
        return;
    }

    // Event IDs are provider-local. Always gate the mapping by provider
    // GUID; otherwise an ID=1 from a file/registry provider could be
    // misreported as PROCESS_CREATE and poison host correlation.
    const kind = classifyEtwEvent(&rec.provider_guid, rec.event_id) orelse {
        // Unknown provider/event combinations are not safe to classify.
        return;
    };
    ev.kind = kind;

    // QLOSS-ETW-WRITEFILTER-001: drop the writes no current rule can act on
    // before they consume the ETW share. A write that DID pass the rule-path
    // check is signal, so it is also exempt from the storm shed below — a
    // System32 write must not be the row the policy discards.
    const is_file_write = std.mem.eql(u8, &rec.provider_guid, &etw.KERNEL_FILE_GUID.guid) and
        rec.event_id == 0x10;
    const critical_write = is_file_write and
        (shouldAdmitEtwWrite(rec.filePath()) or payloadFileHasCriticalPath(ext_data));
    if (is_file_write and !critical_write) {
        _ = g_etw_classes.file_write_filtered.fetchAdd(1, .monotonic);
        return;
    }

    // QLOSS-ETW-DELFILTER-001 (ADR-0014 option A, the delete half): the same
    // rule-path question answered for NameDelete. A delete of a path no
    // kernel-file rule can act on is not enqueued; a delete that DID pass the
    // rule-path check is signal and is exempt from the storm shed below, exactly
    // as a critical write is. Nothing that could raise a rule disappears.
    const is_name_delete = std.mem.eql(u8, &rec.provider_guid, &etw.KERNEL_FILE_GUID.guid) and
        rec.event_id == 0x0B;
    const critical_delete = is_name_delete and
        (pathMatchesKernelFileRule(rec.filePath()) or shouldAdmitEtwWrite(rec.filePath()) or
        payloadFileHasCriticalPath(ext_data));
    if (is_name_delete and !critical_delete) {
        _ = g_etw_classes.name_delete_filtered.fetchAdd(1, .monotonic);
        g_delete_agg.record(rec.filePath(), std.time.milliTimestamp());
        return;
    }

    // Queue storage is bounded; hash and measure the exact bytes that will be
    // copied so forensic metadata cannot claim more payload than was retained.
    const payload_len = @min(ext_data.len, queue.MAX_PAYLOAD_BYTES);
    const payload = ext_data[0..payload_len];

    // QLOSS-ETW-PACE-001: before the shed policy or the queue can refuse this
    // row, give the lane a bounded chance to drain. The session's own buffer is
    // the store behind the pause; `etw.events_lost` reports anything the pause
    // costs there. Counted as a wait, never as a loss.
    if (shouldPaceEtw(currentEtwRoutedLaneOccupancy(), queue.SOURCE_OCCUPANCY_CAP, ETW_PACE_MARGIN)) {
        _ = g_etw_pace_waits.fetchAdd(1, .monotonic);
        paceEtwShare();
    }

    // GAP-015 G3/G4.1: storm shed — File-Write and NameDelete into a
    // nearly-full queue are discarded here (counted as shed policy, not
    // overflow) instead of evicting NameCreate/Process/Registry events
    // downstream. First sightings are exempt (tryExempt) so a new file's
    // content is always evaluated once even mid-storm; FIM duplicates
    // deletes regardless.
    if (!critical_write and !critical_delete and isStormSheddable(&rec.provider_guid, rec.event_id) and
        etwSharePressure(queue.queueDepth(), currentEtwRoutedLaneOccupancy()))
    {
        if (!tryExempt(payload, std.time.milliTimestamp())) {
            _ = g_shed_overload.fetchAdd(1, .monotonic);
            return;
        }
    }

    ev.setPayload(payload);
    _ = queue.pushEvent(ev, payload);
}

/// Classify one ETW record: provider GUID + provider-local event Id -> pipeline kind.
///
/// Ground truth is host evidence (EVT-091: `wevtutil gp <provider>` task and
/// opcode names plus the raw EVENT_DESCRIPTOR dump), pinned by the test at
/// the bottom of this file:
///   Kernel-Process: Id 1 = ProcessStart (task 1). Id 2 = ProcessStop is
///                   deliberately UNMAPPED (G3: exit carries no path TLV,
///                   zero consumers, storm cost) — see the parity test.
///   Kernel-File:    Id 0x0A = NameCreate, 0x0B = NameDelete (tasks 10/11,
///                   keyword FILENAME 0x10), Id 0x10 = Write (task 16,
///                   keyword WRITE 0x200)
///   Kernel-Registry: Id 1 = CreateKey (keyword 0x1000), Id 5 = SetValueKey
///                   (keyword 0x100)
/// Returns null when the pair is unrecognized — the caller drops such
/// records instead of guessing a kind. Every outcome is counted into
/// g_etw_classes for queue.stats composition (GAP-015 G3).
fn classifyEtwEvent(provider_guid: *const [16]u8, event_id: u16) ?event.EventKind {
    if (std.mem.eql(u8, provider_guid, &etw.KERNEL_PROCESS_GUID.guid)) {
        return switch (event_id) {
            1 => blk: {
                _ = g_etw_classes.process_start.fetchAdd(1, .monotonic);
                break :blk .etw_process_create;
            },
            else => blk: {
                _ = g_etw_classes.dropped_unmapped.fetchAdd(1, .monotonic);
                break :blk null;
            },
        };
    } else if (std.mem.eql(u8, provider_guid, &etw.KERNEL_FILE_GUID.guid)) {
        // file_create/file_delete arrive as name-level events; file_modify
        // as Write. Handle-level Create/Read/Cleanup and rename tasks are
        // intentionally unmapped: redundant with the name events or too
        // noisy for the bounded queue.
        return switch (event_id) {
            0x0A => blk: {
                _ = g_etw_classes.file_name_create.fetchAdd(1, .monotonic);
                break :blk .fim_change;
            },
            0x0B => blk: {
                _ = g_etw_classes.file_name_delete.fetchAdd(1, .monotonic);
                break :blk .fim_change;
            },
            0x10 => blk: {
                _ = g_etw_classes.file_write.fetchAdd(1, .monotonic);
                break :blk .fim_change;
            },
            else => blk: {
                _ = g_etw_classes.dropped_unmapped.fetchAdd(1, .monotonic);
                break :blk null;
            },
        };
    } else if (std.mem.eql(u8, provider_guid, &etw.KERNEL_REGISTRY_GUID.guid)) {
        // configs/test/etw_realtime_config.json intent: registry_create_key
        // (Id 1) and registry_set_value (Id 5). The pre-fix gate 0x0E/0x0F
        // was refuted by wevtutil gp: opcodes 45/46 = QuerySecurityKey /
        // SetSecurityKey (ACL operations) — it could never fire on the
        // value writes persistence detection needs.
        return switch (event_id) {
            1 => blk: {
                _ = g_etw_classes.reg_create.fetchAdd(1, .monotonic);
                break :blk .reg_change;
            },
            5 => blk: {
                _ = g_etw_classes.reg_set.fetchAdd(1, .monotonic);
                break :blk .reg_change;
            },
            else => blk: {
                _ = g_etw_classes.dropped_unmapped.fetchAdd(1, .monotonic);
                break :blk null;
            },
        };
    }
    _ = g_etw_classes.dropped_unmapped.fetchAdd(1, .monotonic);
    return null;
}

/// FIM thread: polls file integrity changes and pushes to pipeline.
pub fn fimThread(watcher: *fim_mod.FimWatcher) void {
    diag.info("FIM thread starting", .{});
    if (builtin.os.tag != .windows) {
        diag.info("FIM: non-Windows platform, skipping", .{});
        return;
    }

    // Production defaults remain the Windows system directories. For a
    // controlled observe-only proof, an operator may opt in to one temporary
    // directory through AEGIS_FIM_PROOF_ROOT. This avoids mutating System32
    // while exercising the real ReadDirectoryChangesW -> queue path.
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_FIM_PROOF_ROOT")) |proof_root| {
        defer std.heap.page_allocator.free(proof_root);
        diag.info("FIM observe-only proof root enabled: {s}", .{proof_root});
        watcher.addRule(proof_root, true) catch |err| {
            diag.warn("FIM proof root rule failed: {}", .{err});
        };
    } else |_| {
        watcher.addRule("C:\\Windows\\System32", true) catch {};
        watcher.addRule("C:\\Windows\\SysWOW64", true) catch {};
    }
    watcher.startAll() catch |err| {
        diag.warn("FIM startAll failed: {} — FIM disabled", .{err});
        state.markWorkerFailure(.fim);
        return;
    };
    defer {
        if (!watcher.stopAll()) {
            diag.critical("FIM native watcher teardown failed; failed sessions were retained for owner retry", .{});
            state.markWorkerFailure(.fim);
        }
    }
    state.g_fim_ready.store(true, .release);
    defer state.g_fim_ready.store(false, .release);

    while (!state.g_stop_requested.load(.acquire)) {
        state.g_wd.beatLazy(&state.g_wd_fim_slot, .host_telemetry, "fim");
        const data = watcher.poll();
        // A native session loses a whole batch when its directory buffer
        // overflows. The helper counts it; publish the delta so the loss is
        // visible in queue.stats instead of reading as an idle watcher.
        const native_overflow = watcher.takeOverflow();
        if (native_overflow > 0) {
            _ = state.g_fim_native_overflow.fetchAdd(native_overflow, .monotonic);
        }
        if (data.len > 0) {
            var offset: usize = 0;
            // ADR-0012 measurement: one probe per poll batch. The 64 KiB poll
            // buffer can hold at most 5,461 minimum-size notify records, so
            // 8,192 keys represent any real batch; overflow is counted, never
            // silently evicted.
            var probe_store: [8192]fim_dedup.Entry = undefined;
            var probe = fim_dedup.Probe.init(&probe_store);
            probe.beginBatch();
            var overflow_counted = false;
            while (offset < data.len) {
                var fim_event: fim_mod.FimEvent = .{ .kind = .modified };
                const used = fim_mod.parseNotifyRecord(data[offset..], &fim_event) catch |err| {
                    diag.warn("FIM notification normalization failed: {} offset={d} bytes={d}", .{ err, offset, data.len });
                    break;
                };
                var relative_buf: [512]u8 = undefined;
                const relative_len = fim_event.path_len;
                @memcpy(relative_buf[0..relative_len], fim_event.path[0..relative_len]);
                const relative_path = relative_buf[0..relative_len];
                fim_mod.qualifyPath(watcher.activeRoot(), relative_path, &fim_event) catch |err| {
                    diag.warn("FIM path qualification failed: {}", .{err});
                    if (used == 0) break;
                    offset += used;
                    continue;
                };
                const path = fim_event.path[0..fim_event.path_len];
                // ADR-0012 probe (measurement only; nothing is suppressed).
                _ = state.g_fim_batch_records.fetchAdd(1, .monotonic);
                _ = state.g_fim_poll_batch_records.fetchAdd(1, .monotonic);
                if (probe.observe(path, @intFromEnum(fim_event.kind), 0, 0)) {
                    _ = state.g_fim_batch_duplicates.fetchAdd(1, .monotonic);
                    _ = state.g_fim_poll_batch_duplicates.fetchAdd(1, .monotonic);
                }
                if (probe.overflowed and !overflow_counted) {
                    overflow_counted = true;
                    _ = state.g_fim_batch_overflow.fetchAdd(1, .monotonic);
                }
                var ev = event.IpcEvent.init(.fim_change);
                ev.source = .capture_fim;
                ev.timestamp_ns = @intCast(fim_event.timestamp_ns);
                ev.setPayload(path);
                _ = queue.pushEvent(ev, path);
                diag.metrics.events_emitted.inc();
                if (used == 0) break;
                offset += used;
            }
        }
        std.time.sleep(500 * std.time.ns_per_ms); // poll every 500ms
    }
    diag.info("FIM thread stopped", .{});
}

/// Registry thread: polls registry changes and pushes to pipeline.
pub fn registryThread(monitor: *reg_mon.RegistryMonitor) void {
    diag.info("Registry thread starting", .{});
    if (builtin.os.tag != .windows) {
        diag.info("Registry: non-Windows platform, skipping", .{});
        return;
    }

    // Add default registry monitoring rules and open the native notify keys.
    monitor.addRule("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 1) catch |err| {
        diag.warn("Registry Run rule failed: {}", .{err});
        state.markWorkerFailure(.registry);
        return;
    };
    monitor.addRule("HKLM\\SYSTEM\\CurrentControlSet\\Services", 2) catch |err| {
        diag.warn("Registry Services rule failed: {}", .{err});
        state.markWorkerFailure(.registry);
        return;
    };
    // REG-HKCU-001: the native watcher covers every loaded user hive and
    // normalizes HKU\<SID>\...\Run to this match path. The rule id 3 is the
    // same one configs/runtime.json assigns to the HKCU Run key.
    monitor.addRule("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", 3) catch |err| {
        diag.warn("Registry HKCU Run rule failed: {}", .{err});
        state.markWorkerFailure(.registry);
        return;
    };
    monitor.startAll() catch |err| {
        diag.warn("Registry native watcher start failed: {}", .{err});
        state.markWorkerFailure(.registry);
        return;
    };
    defer monitor.stopAll();
    state.g_registry_ready.store(true, .release);
    defer state.g_registry_ready.store(false, .release);

    while (!state.g_stop_requested.load(.acquire)) {
        state.g_wd.beatLazy(&state.g_wd_registry_slot, .host_telemetry, "registry");
        monitor.pollNative();
        const events = monitor.drain();
        for (events) |reg_ev| {
            var ev = event.IpcEvent.init(.reg_change);
            ev.source = .capture_registry;
            ev.rule_id = reg_ev.rule_id;
            ev.timestamp_ns = @intCast(reg_ev.timestamp_ns);
            // REG-EVIDENCE-001: carry the matched key path into the record; an
            // empty payload made every registry alert unattributable (the
            // canary showed payload_len=0). Bounded by RegEvent.path.
            _ = queue.pushEvent(ev, reg_ev.path[0..reg_ev.path_len]);
            diag.metrics.events_emitted.inc();
        }
        std.time.sleep(500 * std.time.ns_per_ms); // poll every 500ms
    }
    diag.info("Registry thread stopped", .{});
}

/// XDR-005-A: observe-only Windows TCP endpoint telemetry. Polls the owner-
/// PID tables, diffs against the previous snapshot, and pushes one
/// `host_socket_observed` event per newly seen established connection.
///
/// The loop beats the watchdog every iteration, including table-query
/// errors: an advisory source must never cause a daemon restart. Queue
/// refusals are visible in `queue.stats.by_source.capture_host_net`.
pub fn hostNetThread() void {
    diag.info("host_net thread starting", .{});
    if (builtin.os.tag != .windows) {
        diag.info("host_net: non-Windows platform, skipping", .{});
        return;
    }
    defer host_net.noteStopped();

    const poll_ms = host_net.pollIntervalMs();
    diag.info("host_net observe-only TCP table polling active interval_ms={d}", .{poll_ms});

    var tracker = host_net.Tracker{};
    var rows: [host_net.MAX_TRACKED]host_net.Observed = undefined;
    var emit_buf: [host_net.MAX_EMIT_PER_POLL]host_net.Observed = undefined;
    var poll_errors: u64 = 0;

    while (!state.g_stop_requested.load(.acquire)) {
        state.g_wd.beatLazy(&state.g_wd_hostnet_slot, .host_telemetry, "hostnet");

        const result = host_net.poll(&rows) catch |err| {
            poll_errors += 1;
            host_net.notePollError();
            // Advisory source: log the first failure and then sparsely.
            // Every attempt still beats the watchdog above.
            if (poll_errors == 1 or poll_errors % 60 == 0) {
                diag.warn("host_net poll failed ({d} total): {}", .{ poll_errors, err });
            }
            hostNetSleepInterruptible(poll_ms);
            continue;
        };

        host_net.notePoll(result);
        const emitted = tracker.diff(rows[0..result.count], &emit_buf);
        host_net.noteTracker(&tracker);
        for (emit_buf[0..emitted]) |*observed| {
            emitHostObservation(observed);
        }
        host_net.noteEmitted(emitted);

        hostNetSleepInterruptible(poll_ms);
    }

    host_net.noteTracker(&tracker);
    diag.info("host_net thread stopped", .{});
}

fn emitHostObservation(observed: *const host_net.Observed) void {
    var payload_buf: [160]u8 = undefined;
    const payload = host_net.formatPayload(observed, &payload_buf);

    var ev = host_net.toIpcEvent(observed);
    // Same process-wide sequence as the ETW adapter: downstream trace,
    // forensic and XDR joins need one monotonic event identity.
    ev.event_id = diag.metrics.events_emitted.next();
    ev.setPayload(payload);

    const accepted = switch (observed.family) {
        .v4 => queue.pushEvent(ev, payload),
        .v6 => queue.pushEventWithAddrs(ev, payload, observed.remote_addr, observed.local_addr),
    };
    if (!accepted) {
        // queue.stats counts the refusal in by_source.capture_host_net; no
        // second private counter is needed and no observation is retried
        // (the next table poll would see the same live connection).
    }
}

fn hostNetSleepInterruptible(ms: u32) void {
    var remaining = ms;
    while (remaining > 0 and !state.g_stop_requested.load(.acquire)) {
        const step: u32 = @min(remaining, 50);
        std.time.sleep(step * std.time.ns_per_ms);
        remaining -= step;
    }
}

test "ETW classifier gates pinned to host manifest ground truth (EVT-091)" {
    const proc_guid = &etw.KERNEL_PROCESS_GUID.guid;
    const file_guid = &etw.KERNEL_FILE_GUID.guid;
    const reg_guid = &etw.KERNEL_REGISTRY_GUID.guid;
    const unknown: [16]u8 = [_]u8{0} ** 16;

    // Kernel-Process task 1 (wevtutil gp): ProcessStart.
    try std.testing.expectEqual(event.EventKind.etw_process_create, classifyEtwEvent(proc_guid, 1).?);
    // G3: ProcessStop (task 2) is deliberately unmapped — exit carries no
    // path TLV (R1001/R1004 cannot fire), zero consumers read the kind,
    // and every exit cost queue slots in storms.
    try std.testing.expect(classifyEtwEvent(proc_guid, 2) == null);
    // ThreadStart (task 3) has no pipeline kind — must not be guessed.
    try std.testing.expect(classifyEtwEvent(proc_guid, 3) == null);

    // Kernel-File tasks 10/11/16: NameCreate / NameDelete / Write.
    try std.testing.expectEqual(event.EventKind.fim_change, classifyEtwEvent(file_guid, 0x0A).?);
    try std.testing.expectEqual(event.EventKind.fim_change, classifyEtwEvent(file_guid, 0x0B).?);
    try std.testing.expectEqual(event.EventKind.fim_change, classifyEtwEvent(file_guid, 0x10).?);
    // Handle-level Create (task 12) stays unmapped (see classifyEtwEvent).
    try std.testing.expect(classifyEtwEvent(file_guid, 0x0C) == null);

    // Kernel-Registry: CreateKey (Id 1), SetValueKey (Id 5).
    try std.testing.expectEqual(event.EventKind.reg_change, classifyEtwEvent(reg_guid, 1).?);
    try std.testing.expectEqual(event.EventKind.reg_change, classifyEtwEvent(reg_guid, 5).?);
    // Refuted pre-fix gate: 0x0E/0x0F = Query/SetSecurityKey (ACL ops,
    // wevtutil opcodes 45/46) — must not classify as registry change.
    try std.testing.expect(classifyEtwEvent(reg_guid, 0x0E) == null);
    try std.testing.expect(classifyEtwEvent(reg_guid, 0x0F) == null);

    // Provider gating: a matching Id from the wrong provider never classifies.
    try std.testing.expect(classifyEtwEvent(file_guid, 1) == null);
    try std.testing.expect(classifyEtwEvent(reg_guid, 2) == null);
    // Unknown provider is dropped, not guessed.
    try std.testing.expect(classifyEtwEvent(&unknown, 1) == null);
}

test "GAP-015 G3/G4 shed predicate mirrors the classifier storm arms" {
    // Parity: exactly the (provider, Id) pairs the classifier maps to
    // Write/Delete pushes are sheddable — nothing more, nothing less.
    try std.testing.expect(isStormSheddable(&etw.KERNEL_FILE_GUID.guid, 0x10));
    try std.testing.expect(isStormSheddable(&etw.KERNEL_FILE_GUID.guid, 0x0B));
    try std.testing.expect(!isStormSheddable(&etw.KERNEL_FILE_GUID.guid, 0x0A));
    try std.testing.expect(!isStormSheddable(&etw.KERNEL_PROCESS_GUID.guid, 1));
    try std.testing.expect(!isStormSheddable(&etw.KERNEL_REGISTRY_GUID.guid, 5));
    const unknown: [16]u8 = [_]u8{0} ** 16;
    try std.testing.expect(!isStormSheddable(&unknown, 0x10));
    // Threshold: below 3/4 the queue absorbs bursts untouched; at and
    // above it Write sheds. Symbolic so queue resizes move the line.
    try std.testing.expect(!shouldShedWrite(0));
    try std.testing.expect(!shouldShedWrite(queue.PIPELINE_QUEUE_SIZE * 3 / 4 - 1));
    try std.testing.expect(shouldShedWrite(queue.PIPELINE_QUEUE_SIZE * 3 / 4));
    try std.testing.expect(shouldShedWrite(queue.PIPELINE_QUEUE_SIZE * 3));
}

test "QLOSS-ETW-PRIORITY-001 sheds low-value ETW rows when its own share is near the cap" {
    // The global storm line still fires first when the whole queue is busy.
    try std.testing.expect(etwSharePressure(queue.PIPELINE_QUEUE_SIZE * 3 / 4, 0));
    // A busy ETW share alone is enough, even while the queue looks calm: this
    // is the shape the 2026-11-11 soak produced (quota drops with shed=0).
    const cap = queue.SOURCE_OCCUPANCY_CAP;
    try std.testing.expect(!etwSharePressure(0, cap - ETW_SHARE_MARGIN - 1));
    try std.testing.expect(etwSharePressure(0, cap - ETW_SHARE_MARGIN));
    try std.testing.expect(etwSharePressure(0, cap));
    // Saturation arithmetic: an absurd occupancy cannot wrap and look calm.
    try std.testing.expect(etwSharePressure(0, std.math.maxInt(u64)));
    // The reservation is meaningful but small relative to the share.
    try std.testing.expect(ETW_SHARE_MARGIN < cap / 4);
}

test "QLOSS-ETW-PACE-001: ETW paces at its own share, and a saturated counter cannot wrap out of pressure" {
    const cap = queue.SOURCE_OCCUPANCY_CAP;
    // Below the margin there is nothing to wait for.
    try std.testing.expect(!shouldPaceEtw(0, cap, ETW_PACE_MARGIN));
    try std.testing.expect(!shouldPaceEtw(cap - ETW_PACE_MARGIN - 1, cap, ETW_PACE_MARGIN));
    // At the margin, and past it, the lane waits instead of pushing.
    try std.testing.expect(shouldPaceEtw(cap - ETW_PACE_MARGIN, cap, ETW_PACE_MARGIN));
    try std.testing.expect(shouldPaceEtw(cap, cap, ETW_PACE_MARGIN));
    // Saturating arithmetic: an absurd occupancy cannot wrap and look calm.
    try std.testing.expect(shouldPaceEtw(std.math.maxInt(u64), cap, ETW_PACE_MARGIN));
    // Provider-specific queue lanes still share one ETW session. A file or
    // registry backlog must therefore trigger the same session pause.
    try std.testing.expectEqual(cap - ETW_PACE_MARGIN - 1, etwRoutedLaneOccupancy(cap - ETW_PACE_MARGIN - 1, 0, 0));
    try std.testing.expect(!shouldPaceEtw(etwRoutedLaneOccupancy(0, cap - ETW_PACE_MARGIN - 1, 0), cap, ETW_PACE_MARGIN));
    try std.testing.expect(shouldPaceEtw(etwRoutedLaneOccupancy(0, cap - ETW_PACE_MARGIN, 0), cap, ETW_PACE_MARGIN));
    try std.testing.expect(shouldPaceEtw(etwRoutedLaneOccupancy(0, 0, cap - ETW_PACE_MARGIN), cap, ETW_PACE_MARGIN));
    try std.testing.expectEqual(std.math.maxInt(u64), etwRoutedLaneOccupancy(std.math.maxInt(u64), 1, 1));
    // The pause line must not sit above the shed line, or a paced row would
    // still be shed before the wait could help.
    try std.testing.expect(ETW_PACE_MARGIN == ETW_SHARE_MARGIN);
    // The bound is the same 5 ms as PACE-MF-001: a stuck consumer ends in a
    // counted outcome, never in a hung ProcessTrace thread.
    try std.testing.expect(ETW_PACE_MAX_WAITS_MS <= 5);
}

test "QLOSS-ETW-WRITEFILTER-001 admits only paths a current rule can act on" {
    try std.testing.expect(shouldAdmitEtwWrite("C:\\Windows\\System32\\evil.dll"));
    try std.testing.expect(shouldAdmitEtwWrite("C:\\Windows\\SysWOW64\\x.dll"));
    try std.testing.expect(shouldAdmitEtwWrite("C:\\Windows\\System32\\drivers\\etc\\hosts"));
    // ETW may hand us an NT device path instead of a drive letter.
    try std.testing.expect(shouldAdmitEtwWrite(
        "\\Device\\HarddiskVolume3\\Windows\\System32\\evil.dll",
    ));
    try std.testing.expect(shouldAdmitEtwWrite(
        "\\Device\\HarddiskVolume3\\Windows\\SysWOW64\\x.dll",
    ));
    try std.testing.expect(shouldAdmitEtwWrite(
        "C:\\Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.lnk",
    ));
    // Generic writes are not matched by R1001/R1002/R1003/R1004/R1005.
    try std.testing.expect(!shouldAdmitEtwWrite("C:\\Users\\u\\Documents\\report.docx"));
    try std.testing.expect(!shouldAdmitEtwWrite("D:\\temp\\churn.tmp"));
    // No decoded path cannot match a path rule; it is queue pressure.
    try std.testing.expect(!shouldAdmitEtwWrite(""));
}

test "QLOSS-ETW-WRITEFILTER-001 finds a protected file path in the raw TLV" {
    const p = "C:\\Windows\\System32\\evil.dll";
    var buf: [256]u8 = undefined;
    @memcpy(buf[0..4], "AEGT");
    writeU16Le(&buf, 4, 3);
    writeU16Le(&buf, 6, @intCast(p.len));
    @memcpy(buf[8..][0..p.len], p);
    try std.testing.expect(payloadFileHasCriticalPath(buf[0 .. 8 + p.len]));

    // A non-critical FileName TLV is filtered.
    const generic = "C:\\Users\\u\\Documents\\report.docx";
    writeU16Le(&buf, 6, @intCast(generic.len));
    @memcpy(buf[8..][0..generic.len], generic);
    try std.testing.expect(!payloadFileHasCriticalPath(buf[0 .. 8 + generic.len]));

    // The writing process's ImageName is kind 1 and must NOT admit the write,
    // even when it is a System32 image.
    const img = "C:\\Windows\\System32\\svchost.exe";
    writeU16Le(&buf, 4, 1);
    writeU16Le(&buf, 6, @intCast(img.len));
    @memcpy(buf[8..][0..img.len], img);
    try std.testing.expect(!payloadFileHasCriticalPath(buf[0 .. 8 + img.len]));

    try std.testing.expect(!payloadFileHasCriticalPath(""));
    try std.testing.expect(!payloadFileHasCriticalPath("garbage"));
}

test "QLOSS-ETW-WRITEFILTER-001 filters generic writes and keeps a critical one" {
    while (queue.popEvent()) |_| {}

    var generic = etw.EtwEventRecord{
        .provider_guid = etw.KERNEL_FILE_GUID.guid,
        .event_id = 0x10,
    };
    const generic_path = "C:\\Users\\u\\Documents\\report.docx";
    @memcpy(generic.file_path[0..generic_path.len], generic_path);
    generic.file_path_len = @intCast(generic_path.len);

    const filtered_before = g_etw_classes.file_write_filtered.load(.acquire);
    etwCallback(undefined, &generic, generic_path);
    try std.testing.expectEqual(
        filtered_before + 1,
        g_etw_classes.file_write_filtered.load(.acquire),
    );
    try std.testing.expectEqual(@as(u64, 0), queue.queueDepth());

    var critical = etw.EtwEventRecord{
        .provider_guid = etw.KERNEL_FILE_GUID.guid,
        .event_id = 0x10,
    };
    const critical_path = "C:\\Windows\\System32\\evil.dll";
    @memcpy(critical.file_path[0..critical_path.len], critical_path);
    critical.file_path_len = @intCast(critical_path.len);
    etwCallback(undefined, &critical, critical_path);
    try std.testing.expect(queue.queueDepth() > 0);
    while (queue.popEvent()) |_| {}

    // A write whose structured path did not decode still gets admitted when
    // the raw TLV carries a protected FileName.
    var payload_only = etw.EtwEventRecord{
        .provider_guid = etw.KERNEL_FILE_GUID.guid,
        .event_id = 0x10,
    };
    const p2 = "C:\\Windows\\System32\\payload.dll";
    var tlv: [128]u8 = undefined;
    @memcpy(tlv[0..4], "AEGT");
    writeU16Le(&tlv, 4, 3);
    writeU16Le(&tlv, 6, @intCast(p2.len));
    @memcpy(tlv[8..][0..p2.len], p2);
    etwCallback(undefined, &payload_only, tlv[0 .. 8 + p2.len]);
    try std.testing.expect(queue.queueDepth() > 0);
    while (queue.popEvent()) |_| {}
}

test "GAP-015 G3 classifier counts every outcome" {
    // Delta-based: the EVT-091 test above also classifies, sharing globals.
    const before = g_etw_classes.file_write.load(.acquire);
    const file_guid = &etw.KERNEL_FILE_GUID.guid;
    _ = classifyEtwEvent(file_guid, 0x10);
    _ = classifyEtwEvent(file_guid, 0x10);
    try std.testing.expectEqual(before + 2, g_etw_classes.file_write.load(.acquire));
    const drops = g_etw_classes.dropped_unmapped.load(.acquire);
    _ = classifyEtwEvent(file_guid, 0x0C);
    try std.testing.expectEqual(drops + 1, g_etw_classes.dropped_unmapped.load(.acquire));
}

test "ETW name-create dedupe is minifilter-gated, provider-gated, opcode-exact (#29)" {
    const file_guid = &etw.KERNEL_FILE_GUID.guid;
    const proc_guid = &etw.KERNEL_PROCESS_GUID.guid;
    // Duplicate only when the kernel lane is connected and the switch is on.
    try std.testing.expect(shouldDedupeNameCreate(file_guid, 0x0A, true, true));
    try std.testing.expect(!shouldDedupeNameCreate(file_guid, 0x0A, false, true));
    try std.testing.expect(!shouldDedupeNameCreate(file_guid, 0x0A, true, false));
    // Writes and name deletes are not emitted by the minifilter: never deduped.
    try std.testing.expect(!shouldDedupeNameCreate(file_guid, 0x0B, true, true));
    try std.testing.expect(!shouldDedupeNameCreate(file_guid, 0x10, true, true));
    // The same opcode from another provider is not the duplicate.
    try std.testing.expect(!shouldDedupeNameCreate(proc_guid, 0x0A, true, true));
    const unknown: [16]u8 = [_]u8{0} ** 16;
    try std.testing.expect(!shouldDedupeNameCreate(&unknown, 0x0A, true, true));
}

test "ETW name-create dedupe env switch defaults on and only '0' disables" {
    try std.testing.expect(parseNameDedupeEnv(null));
    try std.testing.expect(!parseNameDedupeEnv("0"));
    try std.testing.expect(parseNameDedupeEnv("1"));
    // Typo-safety: any other value keeps the lane duplicate-suppressed only
    // under the same minifilter gate; it never *removes* a telemetry lane.
    try std.testing.expect(parseNameDedupeEnv("off"));
}

test "ETW providers use separate semantic ingress quotas" {
    try std.testing.expectEqual(event.EventSource.capture_etw, sourceForEtwProvider(&etw.KERNEL_PROCESS_GUID.guid));
    try std.testing.expectEqual(event.EventSource.capture_fim, sourceForEtwProvider(&etw.KERNEL_FILE_GUID.guid));
    try std.testing.expectEqual(event.EventSource.capture_registry, sourceForEtwProvider(&etw.KERNEL_REGISTRY_GUID.guid));

    while (queue.popEvent()) |_| {}
    const registry = etw.EtwEventRecord{ .provider_guid = etw.KERNEL_REGISTRY_GUID.guid, .event_id = 5 };
    etwCallback(undefined, &registry, "registry-value");
    const queued = queue.popEvent().?;
    try std.testing.expectEqual(event.EventKind.reg_change, queued.ev.kind);
    try std.testing.expectEqual(event.EventSource.capture_registry, queued.ev.source);
}

test "GAP-015 G4.1 exemption passes first sighting, sheds repeats, respects bucket" {
    // Test-owned globals, single-threaded runner: reset first.
    g_shed_tokens = SHED_BUCKET_CAP;
    g_shed_last_ms = 0;
    g_shed_seen_idx = 0;
    for (&g_shed_seen) |*s| s.* = 0;
    const exempt0 = g_shed_exempted.load(.acquire);
    const t0: i64 = 1000000;
    try std.testing.expect(tryExempt("payload-A", t0));
    try std.testing.expect(!tryExempt("payload-A", t0 + 10));
    try std.testing.expect(tryExempt("payload-B", t0 + 20));
    try std.testing.expectEqual(exempt0 + 2, g_shed_exempted.load(.acquire));
    // Empty bucket refuses even novelty.
    g_shed_tokens = 0.0;
    g_shed_last_ms = t0 + 20;
    try std.testing.expect(!tryExempt("payload-C", t0 + 20));
    // Refill over wall time reopens (20s at 100/s refills past cap).
    try std.testing.expect(tryExempt("payload-C", t0 + 20 + 20000));
    try std.testing.expectEqual(exempt0 + 3, g_shed_exempted.load(.acquire));
    // Refill math: capped, zero-elapsed passthrough, avalanche bit.
    try std.testing.expectEqual(200.0, shedRefill(150.0, 200.0, 100.0, 1000));
    try std.testing.expectEqual(50.0, shedRefill(50.0, 200.0, 100.0, 0));
    try std.testing.expect(fnv1a64("abc") != fnv1a64("abd"));
}

test "QLOSS-DELAGG: a mass delete folds into one aggregate record per window" {
    var agg = DeleteAggregate{};
    const t0: i64 = 1_000_000;
    // Forward slashes keep the literals readable; prefixOf() splits on both
    // separators because ETW hands back device paths with backslashes.
    agg.record("/Device/HarddiskVolume3/Temp/a.tmp", t0);
    agg.record("/Device/HarddiskVolume3/Temp/b.tmp", t0 + 1);
    agg.record("/Device/HarddiskVolume3/Cache/c.tmp", t0 + 2);

    var buf: [512]u8 = undefined;
    // Not due yet: the window is still open.
    try std.testing.expectEqual(@as(?[]const u8, null), agg.formatDue(t0 + 5_000, &buf));

    const payload = agg.formatDue(t0 + DELETE_AGG_WINDOW_MS, &buf).?;
    try std.testing.expect(std.mem.indexOf(u8, payload, "count=3") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "Temp:2") != null);
    try std.testing.expect(std.mem.indexOf(u8, payload, "sample=") != null);

    // The window reset: nothing to emit until new deletes arrive.
    try std.testing.expectEqual(@as(?[]const u8, null), agg.formatDue(t0 + 2 * DELETE_AGG_WINDOW_MS, &buf));
}
