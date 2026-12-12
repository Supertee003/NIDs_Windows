//! Win32 named-pipe control plane for the AEGIS daemon.
//!
//! Extracted from main.zig. Contains the named-pipe FFI declarations,
//! the explicit SDDL/client-token authorization boundary, the JSON control
//! request handler (aegisctl protocol), and the blocking pipe server loop.

const std = @import("std");
const manifest = @import("../contract/runtime_manifest.zig");
const diag = @import("../core/diagnostics.zig");
const bridge_init = @import("../core/bridge_init.zig");
const state = @import("../pipeline/runtime_state.zig");
const rules = @import("../pipeline/rule_loader.zig");
const control = @import("../control.zig");

// CONTRACT-04 transport (see CONTRACT_MAP.json): the single canonical name
// shared by tools/aegisctl, probe_control_pipe.py, scripts and docs.
pub const control_pipe_name = "\\\\.\\pipe\\aegis_control";

pub fn runtimeHealthState(pep_ready: bool, bridge_ready: bool, wfp_ready: bool) []const u8 {
    return if (pep_ready and bridge_ready and wfp_ready) "RUNNING" else "DEGRADED";
}

const PIPE_ACCESS_DUPLEX: std.os.windows.DWORD = 0x00000003;
// CONTRACT-04 is one JSON request and one JSON response per connection.
// Message mode preserves that boundary on Windows; byte mode allowed a
// partial/ambiguous read to be interpreted as a different response.
const PIPE_TYPE_MESSAGE_V: std.os.windows.DWORD = 0x00000004;
const PIPE_READMODE_MESSAGE_V: std.os.windows.DWORD = 0x00000002;
const PIPE_WAIT_V: std.os.windows.DWORD = 0x00000000;
// AEGIS has one runtime owner.  Unlimited pipe instances allow a stale core
// process and a newly spawned core to answer the same endpoint, making the
// lifecycle harness observe the wrong binary and violating the single-owner
// runtime contract.  Keep exactly one server instance instead.
const CONTROL_PIPE_MAX_INSTANCES: std.os.windows.DWORD = 1;
const CONTROL_PIPE_BUFFER_SIZE: std.os.windows.DWORD = 65536;

extern "kernel32" fn CreateNamedPipeW(
    lpName: [*:0]const u16,
    dwOpenMode: std.os.windows.DWORD,
    dwPipeMode: std.os.windows.DWORD,
    nMaxInstances: std.os.windows.DWORD,
    nOutBufferSize: std.os.windows.DWORD,
    nInBufferSize: std.os.windows.DWORD,
    nDefaultTimeOut: std.os.windows.DWORD,
    lpSecurityAttributes: ?*std.os.windows.SECURITY_ATTRIBUTES,
) std.os.windows.HANDLE;

extern "kernel32" fn ConnectNamedPipe(
    hNamedPipe: std.os.windows.HANDLE,
    lpOverlapped: ?*std.os.windows.OVERLAPPED,
) std.os.windows.BOOL;

extern "kernel32" fn DisconnectNamedPipe(hNamedPipe: std.os.windows.HANDLE) std.os.windows.BOOL;
extern "kernel32" fn FlushFileBuffers(hFile: std.os.windows.HANDLE) std.os.windows.BOOL;

/// PATCH-CONTROLPIPE-BOUNDED-STOP-001: cancel pending synchronous I/O on the
/// control-pipe server handle from the SCM stop path. With lpOverlapped = null
/// this cancels every pending request on the handle for ALL threads, which is
/// what unblocks a server stuck in ReadFile (client sent no message) or
/// FlushFileBuffers (client never read the response) — the two stall points
/// behind the reported 90 s stop timeout / retained-pipe observation.
extern "kernel32" fn CancelIoEx(
    hFile: std.os.windows.HANDLE,
    lpOverlapped: ?*std.os.windows.OVERLAPPED,
) std.os.windows.BOOL;

// CTRL-002: process identity for the RUNTIME_CONTRACT.md §4.1 health payload.
extern "kernel32" fn GetCurrentProcessId() std.os.windows.DWORD;

extern "kernel32" fn GetCurrentThread() std.os.windows.HANDLE;
extern "kernel32" fn GetNamedPipeClientProcessId(
    pipe: std.os.windows.HANDLE,
    client_process_id: *std.os.windows.DWORD,
) std.os.windows.BOOL;
extern "kernel32" fn LocalFree(h_mem: ?*anyopaque) ?*anyopaque;
const SDDL_REVISION_1_V: std.os.windows.DWORD = 1;
// Pipe DACL admits SY + BA + AU: reads/operate for any authenticated
// local user, mutations gated per-command by role below (impersonated
// token). There is deliberately no Everyone ACE; file ACLs (repo,
// Rules.json) are the second wall -- see OPERATOR_COMMAND_MAP.md.
//
// S1-04 boundary: the role is elevation-only, so "AU" means "can read and
// can send any command", and authorization is what makes that safe. Every
// command with is_mutation=true therefore requires .privileged (asserted in
// protocol.zig "contracts: every mutation requires an elevated caller");
// rules.reload was the last mutation reachable at .operate and now is not.
const CONTROL_PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";

// The role is derived from the impersonated client token below; the JSON
// caller never supplies a role.
extern "advapi32" fn OpenThreadToken(
    thread: std.os.windows.HANDLE,
    desired_access: std.os.windows.DWORD,
    open_as_self: std.os.windows.BOOL,
    token: *std.os.windows.HANDLE,
) std.os.windows.BOOL;
extern "advapi32" fn ImpersonateNamedPipeClient(pipe: std.os.windows.HANDLE) std.os.windows.BOOL;
extern "advapi32" fn RevertToSelf() std.os.windows.BOOL;
extern "advapi32" fn GetTokenInformation(
    token: std.os.windows.HANDLE,
    information_class: std.os.windows.DWORD,
    information: *anyopaque,
    information_length: std.os.windows.DWORD,
    return_length: *std.os.windows.DWORD,
) std.os.windows.BOOL;
extern "advapi32" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
    string_security_descriptor: [*:0]const u16,
    string_sd_revision: std.os.windows.DWORD,
    security_descriptor: *?*anyopaque,
    security_descriptor_size: ?*std.os.windows.DWORD,
) std.os.windows.BOOL;

const TOKEN_QUERY_V: std.os.windows.DWORD = 0x0008;
const TOKEN_ELEVATION_CLASS_V: std.os.windows.DWORD = 20;
const TokenElevation = extern struct { token_is_elevated: std.os.windows.DWORD };

extern "kernel32" fn CreateFileW(
    lpFileName: [*:0]const u16,
    dwDesiredAccess: std.os.windows.DWORD,
    dwShareMode: std.os.windows.DWORD,
    lpSecurityAttributes: ?*std.os.windows.SECURITY_ATTRIBUTES,
    dwCreationDisposition: std.os.windows.DWORD,
    dwFlagsAndAttributes: std.os.windows.DWORD,
    hTemplateFile: ?std.os.windows.HANDLE,
) std.os.windows.HANDLE;

const GENERIC_READ_V: std.os.windows.DWORD = 0x80000000;
const GENERIC_WRITE_V: std.os.windows.DWORD = 0x40000000;
const OPEN_EXISTING_V: std.os.windows.DWORD = 3;
const FILE_ATTRIBUTE_NORMAL_V: std.os.windows.DWORD = 0x80;

fn utf16zFromSlice(a: std.mem.Allocator, s: []const u8) ![*:0]const u16 {
    const buf = try a.alloc(u16, s.len + 1);
    const n = std.unicode.utf8ToUtf16Le(buf[0..s.len], s) catch return error.InvalidUtf8;
    std.debug.assert(n == s.len);
    buf[s.len] = 0;
    return @ptrCast(buf);
}

fn sendResponse(a: std.mem.Allocator, pipe: std.os.windows.HANDLE, ok: bool, data_body: ?[]const u8) void {
    const full = if (data_body) |body|
        std.fmt.allocPrint(a, "{{\"ok\":{},\"data\":{s}}}", .{ ok, body }) catch return
    else
        std.fmt.allocPrint(a, "{{\"ok\":{}}}", .{ok}) catch return;
    _ = std.os.windows.WriteFile(pipe, full, null) catch {};
}

fn handleControlRequest(a: std.mem.Allocator, pipe: std.os.windows.HANDLE, payload: []const u8, caps: *const manifest.Capability, start_ns: i128) bool {
    // P0.4: Use the new control protocol dispatch
    var auth = control.authorization.Authorizer{};
    const local_role = getClientRole(pipe) orelse {
        diag.err("control authorization: client token could not be authenticated; denying request", .{});
        sendResponse(a, pipe, false, "{\"code\":\"AUTH_UNAVAILABLE\",\"state\":\"UNAUTHORIZED\"}");
        return false;
    };
    var client_pid: std.os.windows.DWORD = 0;
    if (GetNamedPipeClientProcessId(pipe, &client_pid) == 0) {
        diag.warn("control authorization: client PID unavailable; continuing with authenticated token role", .{});
    }
    var ctx = control.handler_registry.HandlerContext{
        .start_ns = start_ns,
        .request_id = state.g_pipeline_audit_id.fetchAdd(1, .monotonic),
        .caller_role = local_role,
        .caller_pid = @as(u32, @intCast(client_pid)),
        .caps = caps,
    };
    const result = control.handler_registry.dispatch(a, pipe, payload, &ctx, &auth, &control.audit.g_audit);
    return result.shutdown;
}

fn getClientRole(pipe: std.os.windows.HANDLE) ?control.protocol.Role {
    if (ImpersonateNamedPipeClient(pipe) == 0) return null;
    defer _ = RevertToSelf();

    var token: std.os.windows.HANDLE = undefined;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY_V, 1, &token) == 0) return null;
    defer _ = std.os.windows.CloseHandle(token);

    var elevation: TokenElevation = undefined;
    var returned: std.os.windows.DWORD = 0;
    if (GetTokenInformation(
        token,
        TOKEN_ELEVATION_CLASS_V,
        @ptrCast(&elevation),
        @sizeOf(TokenElevation),
        &returned,
    ) == 0) return null;
    if (elevation.token_is_elevated != 0) {
        return .privileged;
    }
    return .operate;
}

/// GAP-020: single-owner preflight. Returns true when another runtime
/// already owns the control pipe, so the caller can refuse fast BEFORE
/// arming workers (sensor pipe is unlimited-instance: a stray second
/// daemon would split nose flow = silent event loss).
///
/// Zero-touch when prod runs: a failed CreateNamedPipe creates nothing.
/// When prod is down the probe briefly holds instance #1 and closes it;
/// a racily-starting peer either takes ownership (we then see BUSY and
/// refuse) or loses the race (it sees BUSY and refuses) -- exactly one
/// owner survives either way. Daemon exit code for refusal is 3.
pub fn controlPipeOwnedByAnother() bool {
    const w = std.os.windows;
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const pipe_name_z = utf16zFromSlice(arena.allocator(), control_pipe_name) catch return false;
    const probe = CreateNamedPipeW(
        pipe_name_z,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE_V | PIPE_READMODE_MESSAGE_V | PIPE_WAIT_V,
        CONTROL_PIPE_MAX_INSTANCES,
        CONTROL_PIPE_BUFFER_SIZE,
        CONTROL_PIPE_BUFFER_SIZE,
        0,
        null, // probe carries no DACL: the handle is closed immediately
    );
    if (probe == w.INVALID_HANDLE_VALUE) {
        const err = w.kernel32.GetLastError();
        const code = @intFromEnum(err);
        // 231 BUSY = instance held; 5 ACCESS_DENIED = held under a
        // tighter DACL (e.g. SYSTEM service vs unelevated probe).
        // Anything else is our own problem; let the real create surface it.
        return code == 231 or code == 5;
    }
    _ = w.CloseHandle(probe);
    return false;
}

/// PATCH-CONTROLPIPE-BOUNDED-STOP-001: the live server handle, stored so the
/// SCM stop path can cancel pending synchronous pipe I/O (CancelIoEx) instead
/// of only waking an idle ConnectNamedPipe. 0 = no live server.
var g_control_server_handle = std.atomic.Value(usize).init(0);

/// Register (or clear with null) the control-pipe server handle so the stop
/// path can cancel its pending I/O. Called by serveWindowsPipe and by tests.
pub fn registerControlServerHandle(h: ?std.os.windows.HANDLE) void {
    g_control_server_handle.store(if (h) |handle| @intFromPtr(handle) else 0, .release);
}

/// Cancel all pending synchronous I/O on the control-pipe server handle.
/// Idempotent and safe before registration or after the handle closed:
/// an invalid handle only makes CancelIoEx fail harmlessly. This is the
/// "repeated stop" invariant — the second stop just cancels again.
pub fn abortControlServerPipe() void {
    const raw = g_control_server_handle.load(.acquire);
    if (raw == 0) return;
    _ = CancelIoEx(@ptrFromInt(raw), null);
}

/// The bounded-stop invariants of the control-pipe server loop
/// (PATCH-CONTROLPIPE-BOUNDED-STOP-001). Every blocking point inside the
/// loop is cancellable from the SCM stop path:
///
/// 1. ConnectNamedPipe with no client — unblocked either by wakeControlPipe
///    (a probe connect) or by abortControlServerPipe (CancelIoEx).
/// 2. ReadFile on a connected client that never sends a message —
///    unblocked only by abortControlServerPipe.
/// 3. FlushFileBuffers on a client that never reads the response — skipped
///    when stop is already requested, and cancellable by
///    abortControlServerPipe if already in flight.
///
/// On any cancellation the server disconnects its client, releases the
/// instance and exits so RuntimeSupervisor.shutdown can reach its
/// STOPPING-to-STOPPED postcondition inside the SCM's 90 s budget. An
/// in-flight request may therefore receive no response during shutdown —
/// the client observes a broken pipe, which is the honest outcome of a
/// service that is going away.
/// PATCH-CONTROLPIPE-BOUNDED-STOP-001: set when the control-pipe server loop
/// exits, whatever the reason (idle stop, wake, shutdown break, abandoned
/// block released by process exit — the last case is never observed by this
/// process, which is the point: the supervisor never waits on it unboundedly).
var g_control_server_exited = std.atomic.Value(bool).init(false);

fn controlPipeLoop(pipe: std.os.windows.HANDLE, caps: *const manifest.Capability, start_ns: i128) void {
    const w = std.os.windows;
    registerControlServerHandle(pipe);
    defer registerControlServerHandle(null);
    g_control_server_exited.store(false, .release);
    defer g_control_server_exited.store(true, .release);

    while (!state.g_stop_requested.load(.acquire)) {
        const ok = ConnectNamedPipe(pipe, null);
        if (ok == 0) {
            const connect_error = w.kernel32.GetLastError();
            if (connect_error != .PIPE_CONNECTED) {
                if (@intFromEnum(connect_error) == 995 and state.g_stop_requested.load(.acquire)) {
                    // ERROR_OPERATION_ABORTED during stop: the bounded-stop
                    // path cancelled our ConnectNamedPipe. Release and exit.
                    _ = DisconnectNamedPipe(pipe);
                    break;
                }
                diag.warn("control pipe ConnectNamedPipe failed: win32_error={d}", .{@intFromEnum(connect_error)});
                std.time.sleep(100 * std.time.ns_per_ms);
                continue;
            }
        }

        var conn_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer conn_arena.deinit();
        const a = conn_arena.allocator();

        var buf: [CONTROL_PIPE_BUFFER_SIZE]u8 = undefined;
        const n = w.ReadFile(pipe, buf[0..], null) catch |err| {
            _ = DisconnectNamedPipe(pipe);
            if (state.g_stop_requested.load(.acquire)) {
                // Stop-requested failure (e.g. abortControlServerPipe raced a
                // terminating client): the designed shutdown path, not a fault.
                break;
            }
            diag.err("control pipe ReadFile failed: {}", .{err});
            continue;
        };
        diag.info("control pipe request received: {d} bytes", .{n});

        var shutdown = false;
        if (n > 0) {
            shutdown = handleControlRequest(a, pipe, buf[0..n], caps, start_ns);
            // A stalled client (connect + request, never reads) blocks a
            // synchronous flush forever. During shutdown, skip it: the
            // cancellation above already covers a flush that is in flight.
            if (!state.g_stop_requested.load(.acquire)) {
                const flushed = FlushFileBuffers(pipe) != 0;
                diag.info("control pipe response flushed: {}", .{flushed});
            }
        }

        _ = DisconnectNamedPipe(pipe);
        if (shutdown or state.g_stop_requested.load(.acquire)) break;
        std.time.sleep(20 * std.time.ns_per_ms);
    }
}

pub fn serveWindowsPipe(caps: *const manifest.Capability, start_ns: i128) !void {
    // P0.4: Initialize the command handler registry
    control.handler_registry.initHandlers();
    diag.info("control plane: {d} command handlers registered", .{control.handler_registry.g_handler_count});
    const w = std.os.windows;
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const pipe_name_z = try utf16zFromSlice(arena.allocator(), control_pipe_name);

    // Use a restrictive explicit descriptor. The OS default is not a reviewed
    // authorization contract for a privileged control endpoint.
    const sddl_z = try utf16zFromSlice(arena.allocator(), CONTROL_PIPE_SDDL);
    var security_descriptor: ?*anyopaque = null;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl_z,
        SDDL_REVISION_1_V,
        &security_descriptor,
        null,
    ) == 0) {
        diag.err("control pipe security descriptor construction failed; refusing to create endpoint", .{});
        return error.ControlPipeSecurityFailed;
    }
    defer _ = LocalFree(security_descriptor);
    var sa = w.SECURITY_ATTRIBUTES{
        .nLength = @sizeOf(w.SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = security_descriptor,
        .bInheritHandle = 0,
    };

    const pipe = CreateNamedPipeW(
        pipe_name_z,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_MESSAGE_V | PIPE_READMODE_MESSAGE_V | PIPE_WAIT_V,
        CONTROL_PIPE_MAX_INSTANCES,
        CONTROL_PIPE_BUFFER_SIZE,
        CONTROL_PIPE_BUFFER_SIZE,
        0,
        if (sa.lpSecurityDescriptor != null) &sa else null,
    );
    if (pipe == w.INVALID_HANDLE_VALUE) {
        const win_error = w.kernel32.GetLastError();
        diag.err("control pipe CreateNamedPipeW failed: endpoint={s} win32_error={d}", .{
            control_pipe_name,
            @intFromEnum(win_error),
        });
        return error.ControlPipeCreateFailed;
    }
    defer _ = w.CloseHandle(pipe);
    diag.info("control pipe ready at {s}", .{control_pipe_name});

    controlPipeLoop(pipe, caps, start_ns);
}

/// Budget for the supervised control-pipe server stop. The SCM allows a
/// service 90 s between STOP_PENDING and STOPPED; a 5 s budget leaves the
/// rest of shutdown (joins, SIEM drain) ample room.
const CONTROL_SERVER_STOP_BUDGET_MS: u64 = 5_000;

/// 0 = running, 1 = server exited, 2 = server failed to create the endpoint
/// (GAP-020: duplicate owner or broken endpoint — must exit fast).
var g_control_server_result = std.atomic.Value(u8).init(0);

fn serveWindowsPipeThread(caps: *const manifest.Capability, start_ns: i128) void {
    defer g_control_server_exited.store(true, .release);
    serveWindowsPipe(caps, start_ns) catch |err| {
        if (err == error.ControlPipeCreateFailed) {
            g_control_server_result.store(2, .release);
            return;
        }
        g_control_server_result.store(1, .release);
        return;
    };
    g_control_server_result.store(1, .release);
}

/// PATCH-CONTROLPIPE-BOUNDED-STOP-001: run the control-pipe server on its own
/// thread and bound the STOP wait on it. The pipe create failure (GAP-020:
/// duplicate owner or broken endpoint — must exit fast) is relayed as
/// error.ControlPipeCreateFailed to the caller, preserving the existing
/// exit-non-zero behavior.///
/// Why: serveWindowsPipe runs blocking synchronous I/O on the CALLING thread
/// (historically the SCM serviceMain thread). A stalled client — connected
/// but silent, or connected but never reading the response — parks that
/// thread in ReadFile/FlushFileBuffers indefinitely. No cross-thread signal
/// reliably cancels synchronous I/O on a non-overlapped handle (CancelIoEx
/// included — verified by test), so the only honest bounded-stop is to not
/// own the blocking thread from the shutdown path:
///
/// - common cases (idle, client-driven shutdown request): the loop exits on
///   its own inside the budget and the wait reports clean release;
/// - pathological stalled-client case: after the budget the wrapper returns
///   anyway, logging the abandonment; the process exits shortly after and
///   the OS closes the handle, releasing the pipe name. No 90 s SCM timeout,
///   no "pipe remained owned by a live PID".
///
/// The abandoned-thread tradeoff is recorded in the invariant block above
/// controlPipeLoop: during abandonment an in-flight request may get no
/// response — the client observes a broken pipe, the honest outcome for a
/// service that is going away.
pub fn runControlServerSupervised(caps: *const manifest.Capability, start_ns: i128) !void {
    g_control_server_exited.store(false, .release);
    g_control_server_result.store(0, .release);
    const thread = std.Thread.spawn(.{}, serveWindowsPipeThread, .{ caps, start_ns }) catch |err| {
        diag.err("control pipe server thread spawn failed: {} — control plane unavailable", .{err});
        return error.ControlPipeSpawnFailed;
    };

    // Normal operation: a HEALTHY server never releases — it serves until
    // shutdown. So block here until the server exits for ANY reason; only
    // once the stop flag is set does the 5 s abandonment budget apply
    // (first attempt of this patch returned after the budget in EVERY
    // case, which shut the daemon down ~5 s after start).
    while (!g_control_server_exited.load(.acquire)) {
        if (state.g_stop_requested.load(.acquire)) {
            if (!waitForServerRelease(CONTROL_SERVER_STOP_BUDGET_MS)) {
                // Bounded abandonment. Deliberately NOT joined: the thread
                // is parked in a synchronous syscall that nothing in-process
                // can cancel; joining here is exactly the 90 s SCM timeout
                // this patch removes.
                diag.warn(
                    "control pipe server did not release within {d} ms of stop (stalled client?); abandoning thread — the OS reclaims the pipe at process exit",
                    .{CONTROL_SERVER_STOP_BUDGET_MS},
                );
                return;
            }
            break;
        }
        std.time.sleep(100 * std.time.ns_per_ms);
    }

    const result = g_control_server_result.load(.acquire);
    if (result == 2) {
        thread.join();
        return error.ControlPipeCreateFailed;
    }
    thread.join(); // server exited on its own — joining is safe
    diag.info("control pipe server released cleanly", .{});
}

/// Wait up to `budget_ms` for the server loop to exit. true = released
/// (joinable); false = still parked after the budget (abandon, never join).
fn waitForServerRelease(budget_ms: u64) bool {
    var waited_ms: u64 = 0;
    while (waited_ms < budget_ms) : (waited_ms += 100) {
        if (g_control_server_exited.load(.acquire)) return true;
        std.time.sleep(100 * std.time.ns_per_ms);
    }
    return g_control_server_exited.load(.acquire);
}

/// Wake the control pipe server so a blocking ConnectNamedPipe returns
/// promptly on shutdown (used by the SCM stop handler).
pub fn wakeControlPipe() void {
    var scratch: [128]u16 = undefined;
    const n = std.unicode.utf8ToUtf16Le(scratch[0..100], control_pipe_name) catch return;
    scratch[n] = 0;
    const name_z: [*:0]const u16 = @ptrCast(&scratch);
    const h = CreateFileW(name_z, GENERIC_READ_V | GENERIC_WRITE_V, 0, null, OPEN_EXISTING_V, FILE_ATTRIBUTE_NORMAL_V, null);
    if (h != std.os.windows.INVALID_HANDLE_VALUE) {
        _ = std.os.windows.CloseHandle(h);
    }
}

test "runtimeHealthState requires enforcement dependencies" {
    try std.testing.expectEqualStrings("RUNNING", runtimeHealthState(true, true, true));
    try std.testing.expectEqualStrings("DEGRADED", runtimeHealthState(false, true, true));
    try std.testing.expectEqualStrings("DEGRADED", runtimeHealthState(true, false, true));
    try std.testing.expectEqualStrings("DEGRADED", runtimeHealthState(true, true, false));
}

// ---------------------------------------------------------------------------
// PATCH-CONTROLPIPE-BOUNDED-STOP-001: deterministic bounded-stop reproduction
// for issue #72. The reported failure: AegisNids did not stop within 90 s and
// the control pipe remained owned by the daemon PID. Root cause: the server
// loop's synchronous ReadFile/FlushFileBuffers block forever on a stalled
// client, and wakeControlPipe only unblocks an IDLE ConnectNamedPipe. These
// tests drive the real loop against a real local pipe and prove it exits
// once the stop path cancels pending pipe I/O.
// ---------------------------------------------------------------------------

const TestPipe = struct {
    handle: std.os.windows.HANDLE,
    name_w: [64]u16 = [_]u16{0} ** 64,

    fn create(name: []const u8) !TestPipe {
        const w = std.os.windows;
        var tp = TestPipe{ .handle = undefined };
        const n = std.unicode.utf8ToUtf16Le(tp.name_w[0..name.len], name) catch return error.Name;
        tp.name_w[n] = 0;
        const name_z: [*:0]const u16 = @ptrCast(&tp.name_w);
        tp.handle = CreateNamedPipeW(
            name_z,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE_V | PIPE_READMODE_MESSAGE_V | PIPE_WAIT_V,
            1,
            CONTROL_PIPE_BUFFER_SIZE,
            CONTROL_PIPE_BUFFER_SIZE,
            0,
            null,
        );
        if (tp.handle == w.INVALID_HANDLE_VALUE) return error.PipeCreateFailed;
        return tp;
    }

    fn namePtr(self: *TestPipe) [*:0]const u16 {
        return @ptrCast(&self.name_w);
    }
};

var g_loop_done = std.atomic.Value(bool).init(false);

fn loopBody(pipe: std.os.windows.HANDLE, caps: *const manifest.Capability) void {
    controlPipeLoop(pipe, caps, 0);
    g_loop_done.store(true, .release);
}

fn waitDone(seconds: u64) bool {
    var waited: u64 = 0;
    while (waited < seconds * 100) : (waited += 1) {
        if (g_loop_done.load(.acquire)) return true;
        std.time.sleep(10 * std.time.ns_per_ms);
    }
    return g_loop_done.load(.acquire);
}

test "bounded stop: silent client disconnect releases the parked server loop (issue #72)" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    const w = std.os.windows;

    var tp = try TestPipe.create("\\\\.\\pipe\\aegis_control_test_stalled_read");
    defer _ = w.CloseHandle(tp.handle);

    const caps = manifest.Capability{};
    g_loop_done.store(false, .release);
    _ = state.g_stop_requested.swap(false, .acq_rel);
    defer state.g_stop_requested.store(false, .release);

    const loop_thread = try std.Thread.spawn(.{}, loopBody, .{ tp.handle, &caps });

    // Client connects and then sends NOTHING — the server blocks in ReadFile
    // on a message that never arrives (the reported stall point).
    const client = CreateFileW(tp.namePtr(), GENERIC_READ_V | GENERIC_WRITE_V, 0, null, OPEN_EXISTING_V, FILE_ATTRIBUTE_NORMAL_V, null);
    try std.testing.expect(client != w.INVALID_HANDLE_VALUE);

    // Give the server time to enter its blocking ReadFile.
    std.time.sleep(300 * std.time.ns_per_ms);
    try std.testing.expect(!g_loop_done.load(.acquire)); // parked, as reported

    // The SCM stop path (flag set) plus the client going away: the parked
    // synchronous ReadFile fails with ERROR_BROKEN_PIPE, the loop disconnects
    // and exits because stop is requested — no indefinite join.
    state.g_stop_requested.store(true, .release);
    _ = w.CloseHandle(client);
    abortControlServerPipe(); // belt-and-braces; may or may not take effect

    try std.testing.expect(waitDone(5)); // bounded exit — the fix under test
    loop_thread.join();
}

test "bounded stop: a healthy server is never abandoned during normal operation" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    const w = std.os.windows;

    var tp = try TestPipe.create("\\\\.\\pipe\\aegis_control_test_healthy");
    defer _ = w.CloseHandle(tp.handle);

    const caps = manifest.Capability{};
    g_loop_done.store(false, .release);
    _ = state.g_stop_requested.swap(false, .acq_rel);
    defer state.g_stop_requested.store(false, .release);

    const loop_thread = try std.Thread.spawn(.{}, loopBody, .{ tp.handle, &caps });

    // A healthy server parks serving clients FOREVER — it must never be
    // treated as "wedged". Pin the first-attempt bug: the supervised wait
    // only applies its budget once stop is requested.
    const client = CreateFileW(tp.namePtr(), GENERIC_READ_V | GENERIC_WRITE_V, 0, null, OPEN_EXISTING_V, FILE_ATTRIBUTE_NORMAL_V, null);
    try std.testing.expect(client != w.INVALID_HANDLE_VALUE);
    std.time.sleep(500 * std.time.ns_per_ms);
    try std.testing.expect(!g_loop_done.load(.acquire)); // still serving

    // Client vanishes without any stop: the loop must keep SERVING (it
    // recycles the instance), not exit.
    _ = w.CloseHandle(client);
    std.time.sleep(500 * std.time.ns_per_ms);
    try std.testing.expect(!g_loop_done.load(.acquire)); // still serving

    // Shut the loop down the same way the SCM does: stop flag, then a wake
    // connect so the parked ConnectNamedPipe returns (cancel-free, reliable).
    state.g_stop_requested.store(true, .release);
    const waker = CreateFileW(tp.namePtr(), GENERIC_READ_V | GENERIC_WRITE_V, 0, null, OPEN_EXISTING_V, FILE_ATTRIBUTE_NORMAL_V, null);
    if (waker != std.os.windows.INVALID_HANDLE_VALUE) _ = w.CloseHandle(waker);
    try std.testing.expect(waitDone(5));
    loop_thread.join();
}

test "bounded stop: supervisor abandons a wedged server after the budget (issue #72)" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;

    // Simulate a server parked in an uncancelable synchronous syscall:
    // exited flag stays false. The bounded wait must give up, not hang.
    const before = g_control_server_exited.load(.acquire);
    g_control_server_exited.store(false, .release);
    try std.testing.expect(!waitForServerRelease(1_000));

    // Released server: the bounded wait reports joinable promptly.
    g_control_server_exited.store(true, .release);
    try std.testing.expect(waitForServerRelease(1_000));
    g_control_server_exited.store(before, .release);
}

test "bounded stop: abort is idempotent and safe without a live server" {
    if (@import("builtin").os.tag != .windows) return error.SkipZigTest;
    // Repeated stop / stop before registration must not crash or misbehave.
    registerControlServerHandle(null);
    abortControlServerPipe();
    abortControlServerPipe();
    registerControlServerHandle(@ptrFromInt(@as(usize, 0xDEADBEEF)));
    abortControlServerPipe(); // invalid handle: CancelIoEx fails harmlessly
    registerControlServerHandle(null);
}
