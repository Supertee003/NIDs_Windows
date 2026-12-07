//! nose_supervisor.zig - SENSOR-SUPERVISE-001
//!
//! The daemon owns network acquisition end to end: it reads the Go sensor's
//! pipe, and (this module) it launches, re-launches and identifies the sensor
//! process itself.
//!
//! Why this exists: before 2026-12-07 nothing in the product started
//! `aegis-nose.exe`. The installer copied the binary, the boot task started
//! only the three services, and the daemon merely listened on the pipe. A
//! reboot therefore left the whole network plane dark, and the pid health
//! reported for the Go subsystem had to be guessed from a process snapshot
//! (which also fails in the service session). Authority for the sensor now
//! rests with the runtime that consumes it.
//!
//! Contract:
//!   - One sensor at a time. If a sensor (ours or an operator's) is already
//!     connected to the pipe, nothing is spawned; the pipe is single-instance
//!     and a second writer would split the event stream.
//!   - The child pid is published in `runtime_state.g_nose_child_pid` from
//!     spawn() until wait() returns, so health names the real process.
//!   - Restart is bounded: 2 s doubling to 30 s, reset once a child has run
//!     for a minute or more. A crash loop stays visible in diagnostics.
//!   - Capture-only (`-capture`) with the canonical pipe name. No policy, no
//!     verdict, no enforcement: acquisition authority is unchanged (ADR-0001).
//!
//! Selector: `AEGIS_NOSE_IFACE` is passed through as `-iface` when set. That
//! is the same variable the daemon already consults before enabling the
//! disjoint lab capture, so both ingress paths always agree on the binding.
//! Unset lets the sensor auto-select a non-loopback adapter.

const std = @import("std");
const builtin = @import("builtin");
const diag = @import("../core/diagnostics.zig");
const state = @import("../pipeline/runtime_state.zig");

extern "kernel32" fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) callconv(.C) usize;
extern "kernel32" fn TerminateProcess(hProcess: usize, uExitCode: u32) callconv(.C) i32;
extern "kernel32" fn CloseHandle(hObject: usize) callconv(.C) i32;
extern "kernel32" fn GetProcessId(hProcess: usize) callconv(.C) u32;
extern "kernel32" fn WaitForSingleObject(hHandle: usize, dwMilliseconds: u32) callconv(.C) u32;
const WAIT_OBJECT_0: u32 = 0;

/// Child.id is an OS handle on Windows and a pid elsewhere. Health reports a
/// pid, so convert once at the spawn site.
fn childPid(child: *const std.process.Child) u32 {
    if (builtin.os.tag == .windows) return GetProcessId(@intFromPtr(child.id));
    return @intCast(child.id);
}

pub const EXE_ENV = "AEGIS_NOSE_EXE";
pub const IFACE_ENV = "AEGIS_NOSE_IFACE";
pub const PIPE_NAME = "\\\\.\\pipe\\aegis_nose";

/// Npcap's loopback selector. FNV-1a over this exact string is the
/// `nose_last_interface_id` the sensor reports for a loopback binding
/// (see nose/producer_identity.go `interfaceIDFor`). Computed at comptime so
/// a typo cannot silently disable the check.
pub const LOOPBACK_SELECTOR = "\\Device\\NPF_Loopback";

pub fn fnv1a32(text: []const u8) u32 {
    var h: u32 = 0x811c9dc5;
    for (text) |b| {
        const c: u32 = b;
        h ^= c;
        h *%= 0x01000193;
    }
    return h;
}

pub const LOOPBACK_INTERFACE_ID: u32 = fnv1a32(LOOPBACK_SELECTOR);

/// True when the sensor's reported interface id names the Npcap loopback
/// adapter. Health surfaces this because a loopback-bound sensor sees no
/// off-host traffic: network detection and XDR joins cannot fire from it.
pub fn isLoopbackInterface(interface_id: u32) bool {
    return interface_id == LOOPBACK_INTERFACE_ID;
}

/// True when a *selector string* names the loopback adapter, in either the
/// exact `\Device\NPF_Loopback` form or any spelling Npcap accepts for it.
pub fn isLoopbackSelector(selector: []const u8) bool {
    const trimmed = std.mem.trim(u8, selector, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(trimmed, LOOPBACK_SELECTOR)) return true;
    var lower_buf: [64]u8 = undefined;
    if (trimmed.len > lower_buf.len) return false;
    const lower = std.ascii.lowerString(lower_buf[0..trimmed.len], trimmed);
    return std.mem.indexOf(u8, lower, "npf_loopback") != null or
        std.mem.startsWith(u8, lower, "loopback");
}

const MIN_BACKOFF_MS: u64 = 2_000;
const MAX_BACKOFF_MS: u64 = 30_000;
const STABLE_RUN_MS: u64 = 60_000;

fn sleepInterruptible(stop: *std.atomic.Value(bool), total_ms: u64) void {
    var remaining = total_ms;
    while (remaining > 0 and !stop.load(.acquire)) {
        const step: u64 = @min(remaining, 100);
        std.time.sleep(step * std.time.ns_per_ms);
        remaining -= step;
    }
}

fn resolveExe(alloc: std.mem.Allocator) ![]u8 {
    if (std.process.getEnvVarOwned(alloc, EXE_ENV)) |explicit| {
        if (explicit.len > 0) return explicit;
        alloc.free(explicit);
    } else |_| {}

    // Default: `aegis-nose.exe` beside the running runtime binary. The
    // installer places both in <install>\runtime, so this survives upgrades
    // and needs no path configuration on the host.
    const dir = try std.fs.selfExeDirPathAlloc(alloc);
    defer alloc.free(dir);
    return std.fs.path.join(alloc, &.{ dir, "aegis-nose.exe" });
}

/// One supervise cycle: spawn the sensor, wait for it, report how long it
/// lived. Returns null when the spawn itself failed.
fn runOnce(stop: *std.atomic.Value(bool), alloc: std.mem.Allocator) ?u64 {
    const exe = resolveExe(alloc) catch |err| {
        _ = state.g_nose_supervisor_failures.fetchAdd(1, .monotonic);
        diag.warn("[NOSE SUP] cannot resolve sensor path: {s}", .{@errorName(err)});
        return null;
    };
    defer alloc.free(exe);

    var argv = std.ArrayList([]const u8).init(alloc);
    defer argv.deinit();
    argv.append(exe) catch return null;
    argv.append("-capture") catch return null;
    argv.append("-pipe") catch return null;
    argv.append(PIPE_NAME) catch return null;

    // SENSOR-BIND-002: a control-plane selection outranks the deployment
    // default in `AEGIS_NOSE_IFACE`; empty means auto-select, and the sensor
    // itself refuses to auto-select loopback.
    var op_buf: [state.MAX_SELECTOR_LEN]u8 = undefined;
    const operator_selector = state.noseSelector(&op_buf);
    const env_selector = std.process.getEnvVarOwned(alloc, IFACE_ENV) catch null;
    defer if (env_selector) |value| alloc.free(value);
    var chosen: []const u8 = "";
    if (operator_selector.len > 0) {
        chosen = operator_selector;
    } else if (env_selector) |value| {
        if (value.len > 0) {
            // SENSOR-BIND-003: `AEGIS_NOSE_IFACE` is a deployment default, and
            // a deployment default that names Npcap's loopback is never valid
            // — it is a lab self-test that outlived the test (the 2026-12-07
            // host carried it machine-wide, so every service restart and every
            // supervisor restart rebound to loopback while all counters looked
            // healthy). A loopback capture stays available through an explicit
            // `sensor.bind`, which is operator-initiated and audited.
            if (isLoopbackSelector(value)) {
                diag.warn("[NOSE SUP] ignoring {s}={s}: loopback is not a deployment default; use sensor.bind for a loopback self-test", .{ IFACE_ENV, value });
            } else {
                chosen = value;
            }
        }
    }
    if (chosen.len > 0) {
        argv.append("-iface") catch return null;
        argv.append(chosen) catch return null;
    }

    var child = std.process.Child.init(argv.items, alloc);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;

    const spawned_at = std.time.milliTimestamp();
    child.spawn() catch |err| {
        _ = state.g_nose_supervisor_failures.fetchAdd(1, .monotonic);
        diag.warn("[NOSE SUP] spawn {s} failed: {s}", .{ exe, @errorName(err) });
        return null;
    };

    const iface_label: []const u8 = if (chosen.len > 0) chosen else "auto";
    const spawned_generation = state.g_nose_selector_generation.load(.acquire);
    const pid = childPid(&child);
    state.g_nose_child_pid.store(pid, .release);
    state.noteNoseBound(iface_label);
    _ = state.g_nose_supervisor_spawns.fetchAdd(1, .monotonic);
    diag.info("[NOSE SUP] sensor started pid={d} iface={s}", .{ pid, iface_label });

    // Wait in bounded slices so a selector change can rebind without a
    // service restart. On Windows the child id is the process handle, so the
    // same handle that was spawned is the one polled and terminated — no
    // process-name lookup and no window where the wrong process could match.
    if (builtin.os.tag == .windows) {
        while (true) {
            const signaled = WaitForSingleObject(@intFromPtr(child.id), 500);
            if (signaled == WAIT_OBJECT_0) break;
            if (stop.load(.acquire)) break;
            if (state.g_nose_selector_generation.load(.acquire) != spawned_generation) {
                diag.info("[NOSE SUP] selector change while pid={d} is live; rebinding", .{pid});
                break;
            }
        }
        // Exit the child we authored (either a rebind or a stop request).
        _ = TerminateProcess(@intFromPtr(child.id), 0);
    }

    const term = child.wait() catch |err| blk: {
        diag.warn("[NOSE SUP] wait on pid={d} failed: {s}", .{ pid, @errorName(err) });
        break :blk null;
    };
    state.g_nose_child_pid.store(0, .release);

    const lived: u64 = @intCast(@max(0, std.time.milliTimestamp() - spawned_at));
    if (term) |t| {
        diag.warn("[NOSE SUP] sensor pid={d} exited ({s}) after {d} ms", .{
            pid,
            @tagName(t),
            lived,
        });
    }
    if (stop.load(.acquire)) return lived;
    return lived;
}

/// SCM STOP must not wait for a sensor that outlived the runtime: end the
/// child we authored before joining the supervisor thread. Only the pid this
/// module published is touched, never a process found by name.
pub fn terminateChild() void {
    if (builtin.os.tag != .windows) return;
    const pid = state.g_nose_child_pid.load(.acquire);
    if (pid == 0) return;
    const handle = OpenProcess(0x1000 | 0x0001, 0, pid); // QUERY_LIMITED_INFORMATION | TERMINATE
    if (handle == 0) return;
    defer _ = CloseHandle(handle);
    _ = TerminateProcess(handle, 0);
    diag.info("[NOSE SUP] terminated supervised sensor pid={d} for shutdown", .{pid});
}

/// Supervisor thread body. Exits when the runtime asks every worker to stop.
pub fn runLoop(stop: *std.atomic.Value(bool)) void {
    if (builtin.os.tag != .windows) {
        diag.info("[NOSE SUP] non-Windows platform, sensor supervision disabled", .{});
        return;
    }
    diag.info("[NOSE SUP] sensor supervision active (pipe={s})", .{PIPE_NAME});

    var backoff_ms: u64 = MIN_BACKOFF_MS;
    while (!stop.load(.acquire)) {
        // A sensor is already on the pipe (ours from a previous cycle, or an
        // operator's). Never spawn a second writer.
        if (state.g_nose_connected.load(.acquire)) {
            sleepInterruptible(stop, 1_000);
            continue;
        }

        const lived = runOnce(stop, std.heap.page_allocator);
        if (stop.load(.acquire)) break;

        if (lived) |ms| {
            if (ms >= STABLE_RUN_MS) backoff_ms = MIN_BACKOFF_MS;
        }
        diag.info("[NOSE SUP] restarting sensor in {d} ms", .{backoff_ms});
        sleepInterruptible(stop, backoff_ms);
        backoff_ms = @min(backoff_ms * 2, MAX_BACKOFF_MS);
    }
    diag.info("[NOSE SUP] sensor supervision stopped", .{});
}

test "SENSOR-BIND-003: a loopback env pin is recognised, a real pin is not" {
    try std.testing.expect(isLoopbackSelector(LOOPBACK_SELECTOR));
    try std.testing.expect(isLoopbackSelector("  \\device\\npf_loopback "));
    try std.testing.expect(isLoopbackSelector("loopback"));
    try std.testing.expect(!isLoopbackSelector(""));
    try std.testing.expect(!isLoopbackSelector("\\Device\\NPF_{5FD31C6E-DE48-44CB-838E-14667A04DA4B}"));
    try std.testing.expect(!isLoopbackSelector("Killer(R) Wi-Fi 6 AX1650i"));
}

test "SENSOR-SUPERVISE-001: loopback interface id is pinned to the sensor's hash" {
    // Guards the health signal: if either side changes the spelling or the
    // hash function, this fails instead of the check silently never firing.
    try std.testing.expectEqual(@as(u32, 4107673295), LOOPBACK_INTERFACE_ID);
    try std.testing.expect(isLoopbackInterface(4107673295));
    try std.testing.expect(!isLoopbackInterface(0x77786c1b));
}
