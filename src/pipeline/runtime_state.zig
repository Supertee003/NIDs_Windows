//! Shared runtime state for the AEGIS daemon.
//!
//! Extracted from main.zig during the god-file refactor.
//! These globals are deliberately centralized so that the control pipe,
//! event queue, rule loader, and event processor can coordinate without
//! circular imports. Access is guarded per the comment on each variable.

const std = @import("std");
const sig = @import("../detection/signature_engine.zig");
const l4 = @import("l4_matcher.zig");
const watchdog = @import("../reliability/watchdog.zig");
const fault = @import("../reliability/fault_injection.zig");
const hist = @import("../reliability/latency_histogram.zig");
const forensic = @import("../forensic/forensic_pipeline.zig");
const policy_ir = @import("../policy/policy_ir.zig");

/// Set by SCM stop / `daemon.shutdown`. Polled by every worker thread.
pub var g_stop_requested = std.atomic.Value(bool).init(false);

// CTRL-002-FALLBACK: the pipe owner query returned failure on the 2026-12-07
// host, so health reported pid 0 for the Go sensor with nothing to explain it.
// When that API fails, resolve the single running aegis-nose.exe by image name.
// A count other than exactly one is refused: health must never name a guess.
const PROCESSENTRY32W = extern struct {
    dwSize: u32 = 0,
    cntUsage: u32 = 0,
    th32ProcessID: u32 = 0,
    th32DefaultHeapID: usize = 0,
    th32ModuleID: u32 = 0,
    cntThreads: u32 = 0,
    th32ParentProcessID: u32 = 0,
    pcPriClassBase: i32 = 0,
    dwFlags: u32 = 0,
    szExeFile: [260]u16 = [_]u16{0} ** 260,
};

extern "kernel32" fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) callconv(.C) usize;
extern "kernel32" fn Process32FirstW(hSnapshot: usize, lppe: *PROCESSENTRY32W) callconv(.C) i32;
extern "kernel32" fn Process32NextW(hSnapshot: usize, lppe: *PROCESSENTRY32W) callconv(.C) i32;
extern "kernel32" fn CloseHandle(hObject: usize) callconv(.C) i32;

/// Exact, case-sensitive comparison of a NUL-terminated UTF-16 image name
/// against an ASCII name. No globbing and no prefix match: `aegis-nose.exe.bak`
/// must not be mistaken for the sensor.
pub fn exeNameEquals(wide: []const u16, ascii: []const u8) bool {
    var n: usize = 0;
    while (n < wide.len and wide[n] != 0) : (n += 1) {}
    if (n != ascii.len) return false;
    for (ascii, 0..) |c, i| {
        if (wide[i] != c) return false;
    }
    return true;
}

/// Pid of the only running `aegis-nose.exe`, or null when absent/ambiguous.
pub fn nosePidFallback() ?u32 {
    const snap = CreateToolhelp32Snapshot(0x00000002, 0); // TH32CS_SNAPPROCESS
    if (snap == 0 or snap == ~@as(usize, 0)) return null;
    defer _ = CloseHandle(snap);
    var entry = PROCESSENTRY32W{};
    entry.dwSize = @sizeOf(PROCESSENTRY32W);
    if (Process32FirstW(snap, &entry) == 0) return null;
    var found: ?u32 = null;
    while (true) {
        if (exeNameEquals(&entry.szExeFile, "aegis-nose.exe")) {
            if (found != null) return null;
            found = entry.th32ProcessID;
        }
        if (Process32NextW(snap, &entry) == 0) break;
    }
    return found;
}

test "CTRL-002 fallback matches the exact image name only" {
    var buf = [_]u16{0} ** 260;
    const name = "aegis-nose.exe";
    for (name, 0..) |c, i| buf[i] = c;
    try std.testing.expect(exeNameEquals(&buf, "aegis-nose.exe"));
    try std.testing.expect(!exeNameEquals(&buf, "aegis-nose.exe.bak"));
    try std.testing.expect(!exeNameEquals(&buf, "aegis_nose.exe"));
}

/// RC-CLOSEOUT / loss envelope: the owner-approved number of lost rows
/// allowed per counter before the runtime calls itself DEGRADED. Default 0
/// preserves the strict pre-budget behaviour. Read once at startup from
/// `AEGIS_LOSS_BUDGET`; never changed at runtime.
pub var g_loss_budget = std.atomic.Value(u64).init(0);

/// Parse `AEGIS_LOSS_BUDGET`. Unset/empty/invalid/negative -> 0 (strict).
pub fn parseLossBudget(value: ?[]const u8) u64 {
    const raw = value orelse return 0;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return 0;
    return std.fmt.parseInt(u64, trimmed, 10) catch 0;
}

/// Read the budget from the environment once. Called before the control pipe
/// starts serving health; a failure keeps the strict default.
pub fn initLossBudgetFromEnv() void {
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_LOSS_BUDGET")) |raw| {
        defer std.heap.page_allocator.free(raw);
        g_loss_budget.store(parseLossBudget(raw), .release);
    } else |_| {
        g_loss_budget.store(0, .release);
    }
}

/// Host mutation remains disabled until the isolated WFP proof opens this
/// gate. Provider readiness alone must never change it. SLICE-C-LAB: the
/// only writer is openPreventionGateLab() below (daemon, lab builds only).
pub var g_prevention_gate_open: bool = false;

/// SLICE-C-LAB: provenance of the gate position. Only the dedicated lab
/// opener may move this off `.closed`; it is never persisted, so a restart
/// re-closes the gate.
pub const GateSource = enum { closed, lab_build_optin };
pub var g_gate_source: GateSource = .closed;

pub const GateOpenOutcome = struct { opened: bool, reason: []const u8 };

/// SLICE-C-LAB: THE single writer of g_prevention_gate_open. Called by the
/// daemon only when compiled with -Dlab-prevention-gate=true (see
/// docs/SLICE_C_LAB_GATE_DESIGN.md). Fails closed on any missing
/// precondition and stays in-memory only.
pub fn openPreventionGateLab(pep_available: bool, provider_ready: bool, tier3_ready: bool, ring_present: bool) GateOpenOutcome {
    if (g_prevention_gate_open) return .{ .opened = true, .reason = "already-open" };
    if (!pep_available) return .{ .opened = false, .reason = "pep-unavailable" };
    if (!provider_ready) return .{ .opened = false, .reason = "provider-not-ready" };
    if (!tier3_ready) return .{ .opened = false, .reason = "tier3-not-ready" };
    if (!ring_present) return .{ .opened = false, .reason = "forensic-ring-absent" };
    g_prevention_gate_open = true;
    g_gate_source = .lab_build_optin;
    return .{ .opened = true, .reason = "opened" };
}
// BE-EVI-097: evidence-log projection (logs/aegis_core.ndjson) on by
// default so file-tail surfaces see live detections. AEGIS_EVIDENCE_LOG=0
// opts out. A failed write never fails detection (drop-on-error in
// forensic_log.log); the forensic ring stays the detection record.
pub var g_evidence_log_enabled: bool = true;

/// Tier-2 brain inspection (daemon -> brain UDP, detections only). Opt-in
/// via AEGIS_BRAIN=1 (default off): without a running brain the datagrams
/// go nowhere, so the pipeline skips formatting entirely when closed.
pub var g_brain_enabled = std.atomic.Value(bool).init(false);
pub var g_cluster_enabled = std.atomic.Value(bool).init(false);

/// TS-authored policy IR (verify-only mirror of configs/policy_ir.json).
/// Loaded at startup when the file exists; the runtime PolicySet
/// (policies.json) stays the sole evaluation authority. Null when absent
/// or invalid — metrics report loaded=false instead of claiming rules.
pub var g_policy_ir: ?@import("../policy/policy_plane.zig").LoadedIr = null;
pub var g_policy_ir_verified = std.atomic.Value(bool).init(false);

// PHASE-1 readiness handshake. Thread creation is not readiness: each worker
// sets its ready flag only after its required initialization succeeds and
// clears it before returning. A failed flag preserves the reason at runtime
// level even when the worker exits quickly.
pub var g_pipeline_ready = std.atomic.Value(bool).init(false);
pub var g_sensor_ready = std.atomic.Value(bool).init(false);
pub var g_nose_ready = std.atomic.Value(bool).init(false);
/// CTRL-002: OS pid of the Go Nose producer connected to the nose pipe.
/// Captured with GetNamedPipeClientProcessId at connect; 0 means the kernel
/// did not report a peer pid (never a guess, never the daemon's own pid).
pub var g_nose_peer_pid = std.atomic.Value(u32).init(0);
// SENSOR-SUPERVISE-001: pid of the Go sensor the daemon itself launched.
// This is an authorship fact, not a process-table guess: it is written by
// the same supervisor that called spawn() and cleared after wait(). Health
// prefers it over both the pipe-owner query and the Toolhelp scan.
pub var g_nose_child_pid = std.atomic.Value(u32).init(0);
pub var g_nose_supervisor_spawns = std.atomic.Value(u64).init(0);

// SENSOR-BIND-002: the sensor adapter is operator-selectable at runtime.
// The control plane publishes a *desired* selector; the supervisor applies it
// by restarting the sensor and records what it actually started ("bound").
// Health, the CLI and the dashboard read the bound value — never the wish —
// so a rejected or not-yet-applied selection can never look like a binding.
pub const MAX_SELECTOR_LEN: usize = 256;
var g_selector_mutex = std.Thread.Mutex{};
var g_desired_selector: [MAX_SELECTOR_LEN]u8 = [_]u8{0} ** MAX_SELECTOR_LEN;
var g_desired_len: usize = 0;
var g_bound_selector: [MAX_SELECTOR_LEN]u8 = [_]u8{0} ** MAX_SELECTOR_LEN;
var g_bound_len: usize = 0;
/// Bumped on every accepted selection; the supervisor compares it with the
/// value it spawned under and rebinds when they differ.
pub var g_nose_selector_generation = std.atomic.Value(u64).init(0);

/// Store an operator selection. False means it did not fit the buffer.
pub fn setNoseSelector(selector: []const u8) bool {
    if (selector.len > MAX_SELECTOR_LEN) return false;
    g_selector_mutex.lock();
    defer g_selector_mutex.unlock();
    @memcpy(g_desired_selector[0..selector.len], selector);
    if (selector.len < MAX_SELECTOR_LEN) @memset(g_desired_selector[selector.len..], 0);
    g_desired_len = selector.len;
    _ = g_nose_selector_generation.fetchAdd(1, .release);
    return true;
}

/// Copy the desired selector into `out` and return the written slice.
pub fn noseSelector(out: []u8) []const u8 {
    g_selector_mutex.lock();
    defer g_selector_mutex.unlock();
    const n = @min(g_desired_len, out.len);
    @memcpy(out[0..n], g_desired_selector[0..n]);
    return out[0..n];
}

/// Record the selector the running sensor was actually started with.
pub fn noteNoseBound(selector: []const u8) void {
    g_selector_mutex.lock();
    defer g_selector_mutex.unlock();
    const n = @min(selector.len, MAX_SELECTOR_LEN);
    @memcpy(g_bound_selector[0..n], selector[0..n]);
    if (n < MAX_SELECTOR_LEN) @memset(g_bound_selector[n..], 0);
    g_bound_len = n;
}

test "SENSOR-BIND-002: desired and bound selectors are separate facts" {
    const g0 = g_nose_selector_generation.load(.acquire);
    try std.testing.expect(setNoseSelector("VMnet1"));
    var buf: [MAX_SELECTOR_LEN]u8 = undefined;
    try std.testing.expectEqualStrings("VMnet1", noseSelector(&buf));
    // A wish is not a binding: until the supervisor applies it, `bound` stays
    // whatever was last started (empty on a fresh runtime).
    var bound_buf: [MAX_SELECTOR_LEN]u8 = undefined;
    try std.testing.expect(noseBoundSelector(&bound_buf).len == 0 or
        !std.mem.eql(u8, noseBoundSelector(&bound_buf), "VMnet1"));
    noteNoseBound("VMnet1");
    try std.testing.expectEqualStrings("VMnet1", noseBoundSelector(&bound_buf));
    try std.testing.expectEqual(g0 + 1, g_nose_selector_generation.load(.acquire));
    // "auto" clears the pin.
    try std.testing.expect(setNoseSelector(""));
    try std.testing.expectEqual(@as(usize, 0), noseSelector(&buf).len);
    try std.testing.expectEqual(g0 + 2, g_nose_selector_generation.load(.acquire));
}

/// Copy the bound selector into `out` and return the written slice.
pub fn noseBoundSelector(out: []u8) []const u8 {
    g_selector_mutex.lock();
    defer g_selector_mutex.unlock();
    const n = @min(g_bound_len, out.len);
    @memcpy(out[0..n], g_bound_selector[0..n]);
    return out[0..n];
}
pub var g_nose_supervisor_failures = std.atomic.Value(u64).init(0);

pub var g_etw_ready = std.atomic.Value(bool).init(false);
pub var g_fim_ready = std.atomic.Value(bool).init(false);
pub var g_registry_ready = std.atomic.Value(bool).init(false);
pub var g_worker_failed = std.atomic.Value(bool).init(false);

pub const WorkerFailureKind = enum(u8) {
    none = 0,
    pipeline = 1,
    sensor = 2,
    nose = 3,
    etw = 4,
    fim = 5,
    registry = 6,
};

pub var g_worker_failure_kind = std.atomic.Value(u8).init(@intFromEnum(WorkerFailureKind.none));
pub var g_worker_failure_mask = std.atomic.Value(u8).init(0);

test "loss budget env parse: unset/invalid keep the strict default" {
    try std.testing.expectEqual(@as(u64, 0), parseLossBudget(null));
    try std.testing.expectEqual(@as(u64, 0), parseLossBudget(""));
    try std.testing.expectEqual(@as(u64, 0), parseLossBudget("   "));
    try std.testing.expectEqual(@as(u64, 0), parseLossBudget("not-a-number"));
    try std.testing.expectEqual(@as(u64, 0), parseLossBudget("-5"));
    try std.testing.expectEqual(@as(u64, 3500), parseLossBudget("3500"));
    try std.testing.expectEqual(@as(u64, 3500), parseLossBudget(" 3500\n"));
}

test "runtime fail-closed defaults hold (BYTE-ORDER-096 audit)" {
    // Pinned boot posture: prevention closed (the only writer is
    // openPreventionGateLab, called solely by the daemon behind the lab
    // build option; default builds have no reachable caller), gate
    // provenance closed, evidence log on, no policy mirror loaded, all
    // readiness flags clear, no recorded worker failure. Only daemon paths
    // and live worker threads mutate these; unit tests restore any state
    // they touch, so any drift here is a real regression.
    try std.testing.expect(!g_prevention_gate_open);
    try std.testing.expect(g_gate_source == .closed);
    try std.testing.expect(g_evidence_log_enabled);
    try std.testing.expect(g_policy_ir == null);
    try std.testing.expect(!g_policy_ir_verified.load(.acquire));
    // POLICY-MUTATE-001: verdict labels start ON with no live override; this
    // is behaviour-preserving from the pre-slice runtime.
    try std.testing.expect(g_policy_evaluation_enabled.load(.acquire));
    try std.testing.expect(g_live_policy_set.load(.acquire) == null);
    try std.testing.expectEqual(@as(u64, 0), g_policy_set_generation.load(.acquire));
    try std.testing.expect(!g_pipeline_ready.load(.acquire));
    try std.testing.expect(!g_sensor_ready.load(.acquire));
    try std.testing.expect(!g_nose_ready.load(.acquire));
    try std.testing.expect(!g_etw_ready.load(.acquire));
    try std.testing.expect(!g_fim_ready.load(.acquire));
    try std.testing.expect(!g_registry_ready.load(.acquire));
    try std.testing.expect(!g_worker_failed.load(.acquire));
    try std.testing.expectEqual(WorkerFailureKind.none, @as(WorkerFailureKind, @enumFromInt(g_worker_failure_kind.load(.acquire))));
    try std.testing.expectEqual(@as(u8, 0), g_worker_failure_mask.load(.acquire));
}

fn resetGateForTest() void {
    g_prevention_gate_open = false;
    g_gate_source = .closed;
}

test "SLICE-C-LAB: prevention gate stays closed unless every lab precondition holds" {
    defer resetGateForTest();
    try std.testing.expect(!openPreventionGateLab(false, true, true, true).opened);
    try std.testing.expect(!g_prevention_gate_open);
    try std.testing.expect(!openPreventionGateLab(true, false, true, true).opened);
    try std.testing.expect(!g_prevention_gate_open);
    try std.testing.expect(!openPreventionGateLab(true, true, false, true).opened);
    try std.testing.expect(!g_prevention_gate_open);
    try std.testing.expect(!openPreventionGateLab(true, true, true, false).opened);
    try std.testing.expect(!g_prevention_gate_open);
    try std.testing.expect(g_gate_source == .closed);
}

test "SLICE-C-LAB: gate opens only via the dedicated writer and records its source" {
    defer resetGateForTest();
    const r = openPreventionGateLab(true, true, true, true);
    try std.testing.expect(r.opened);
    try std.testing.expect(std.mem.eql(u8, r.reason, "opened"));
    try std.testing.expect(g_prevention_gate_open);
    try std.testing.expect(g_gate_source == .lab_build_optin);
    const again = openPreventionGateLab(true, true, true, true);
    try std.testing.expect(again.opened);
    try std.testing.expect(std.mem.eql(u8, again.reason, "already-open"));
}

pub fn markWorkerFailure(kind: WorkerFailureKind) void {
    g_worker_failure_kind.store(@intFromEnum(kind), .release);
    if (kind != .none) {
        const shift: u3 = @intCast(@intFromEnum(kind) - 1);
        const bit: u8 = @as(u8, 1) << shift;
        _ = g_worker_failure_mask.fetchOr(bit, .acq_rel);
    }
    g_worker_failed.store(true, .release);
}

pub fn workerFailureReason() []const u8 {
    return switch (@as(WorkerFailureKind, @enumFromInt(g_worker_failure_kind.load(.acquire)))) {
        .none => "none",
        .pipeline => "pipeline_init_failed",
        .sensor => "sensor_init_failed",
        .nose => "nose_init_failed",
        .etw => "etw_init_failed",
        .fim => "fim_init_failed",
        .registry => "registry_init_failed",
    };
}

pub fn workerFailureMask() u8 {
    return g_worker_failure_mask.load(.acquire);
}

// --- Pipeline counters (written by the pipeline/nose threads, read by the
// control-pipe thread for health/metrics). All atomics: plain u64/bool here
// used to be cross-thread data races (control handlers read while workers
// write). Ordering: writers use .monotonic (counters need no ordering
// beyond atomicity), readers use .acquire.
pub var g_pipeline_events_processed = std.atomic.Value(u64).init(0);
pub var g_pipeline_detections = std.atomic.Value(u64).init(0);
// HARDEN-EVADE-001: analyzer failures on the fail-open path (inspect_packet
// returned an error and the packet was passed unflagged). Every increment is
// an event that analysis did NOT cover; a spike is evasion pressure (or a
// bug), never silence. Fail-open stays, but it is observable now.
pub var g_analyze_errors = std.atomic.Value(u64).init(0);
// FE-DEF-095a: daemon-owned DEFCON inputs. Critical = matched detections
// whose final (possibly incident-escalated) severity is critical or
// emergency. Confirmed = BLOCKED_CONFIRMED receipts only (verified
// EnforcementReceipt + host effect). Both counted at emission, read by
// control/defcon.zig via healthJson. Never file-derived.
pub var g_critical_detections = std.atomic.Value(u64).init(0);
// DEFCON-SEVERITY-001: the DEFCON ladder is severity-weighted, so the two
// bands below critical need their own counters. Same discipline as
// g_critical_detections: matched detections only (never host telemetry,
// never file contents), counted at emission with the final severity.
//   high   = alert | error      (brainSeverity "High")
//   medium = warning | notice   (brainSeverity "Medium")
// Informational/low detections are deliberately not counted: a busy but
// clean host must not raise the threat posture.
pub var g_high_detections = std.atomic.Value(u64).init(0);
pub var g_medium_detections = std.atomic.Value(u64).init(0);
pub var g_confirmed_blocks = std.atomic.Value(u64).init(0);
// QUAR-RCPT-094: confirmed-quarantine counter, incremented ONLY on the
// receipt-verified quarantine path in dispatchWithReceipt (same
// daemon-owned discipline as confirmed blocks). DEFCON's `confirmed`
// input still reads blocks only — quarantines are reported via health,
// not folded into the DEFCON ladder without a threshold review.
pub var g_confirmed_quarantines = std.atomic.Value(u64).init(0);
// ANOM-COUNT-035: g_pipeline_anomalies removed (write-only, zero readers).
// Anomaly counts live in AnomalyDetector.anomalies_emitted (detector-owned)
// and diag.metrics.anomalies_detected (metrics-snapshot feed).
pub var g_pipeline_correlations = std.atomic.Value(u64).init(0);
pub var g_rules_loaded = std.atomic.Value(u32).init(0);
pub var g_policies_loaded = std.atomic.Value(u32).init(0);
pub var g_pipeline_policies_matched = std.atomic.Value(u64).init(0);
pub var g_forensic_records_written = std.atomic.Value(u64).init(0);
// ALERT-FILE-001: file-only local alert counters. g_alerts_written increments
// only after a complete NDJSON line + newline is appended; failures are counted
// separately so the dashboard never derives a fake count from a bounded tail.
pub var g_alerts_written = std.atomic.Value(u64).init(0);
pub var g_alerts_write_failed = std.atomic.Value(u64).init(0);

// POLICY-MUTATE-001 -------------------------------------------------------
// Evidence-verdict gate. TRUE (the boot default) preserves today's behaviour:
// a matched policy adds an evidence label to the forensic record. FALSE
// suppresses ONLY that label. Detection (rule match, severity, forensic
// record) and the PEP branch are never gated by this flag.
pub var g_policy_evaluation_enabled = std.atomic.Value(bool).init(true);

// The live policy set used for evidence verdicts. Published atomically by
// policy.reload; the pipeline loads the pointer once per event. A published
// set is IMMUTABLE: reload never mutates it, so concurrent evaluation and a
// swap cannot race on its contents. Superseded sets are retired, never freed
// while a worker may still hold the pointer, and released at shutdown after
// every worker thread has been joined.
pub var g_live_policy_set: std.atomic.Value(?*policy_ir.LoadedPolicySet) =
    std.atomic.Value(?*policy_ir.LoadedPolicySet).init(null);
pub var g_policy_set_mutex = std.Thread.Mutex{};
pub var g_retired_policy_sets = std.ArrayList(*policy_ir.LoadedPolicySet).init(std.heap.page_allocator);
/// Bumped only after a successful atomic swap; a CLI postcondition reads it so
/// a no-op cannot masquerade as a reload.
pub var g_policy_set_generation = std.atomic.Value(u64).init(0);

/// Resolve the policy set an event should evaluate against, or null when the
/// evidence-verdict gate is OFF. Pure w.r.t. detection: the caller leaves the
/// rule match and PEP flow untouched when this returns null.
pub fn effectivePolicySet(fallback: *policy_ir.PolicySet) ?*const policy_ir.PolicySet {
    if (!g_policy_evaluation_enabled.load(.acquire)) return null;
    if (g_live_policy_set.load(.acquire)) |live| return &live.ps;
    return fallback;
}

/// Publish a freshly loaded set and retire the previous one. The old set stays
/// alive until freeRetiredPolicySets() runs at shutdown (after thread joins),
/// so a pipeline holding its pointer can never be freed underneath it.
pub fn publishPolicySet(set: *policy_ir.LoadedPolicySet) void {
    g_policy_set_mutex.lock();
    defer g_policy_set_mutex.unlock();
    if (g_live_policy_set.load(.acquire)) |old| {
        // Allocation failure leaks a set rather than risking a use-after-free.
        g_retired_policy_sets.append(old) catch {};
    }
    g_live_policy_set.store(set, .release);
    _ = g_policy_set_generation.fetchAdd(1, .monotonic);
}

/// Shutdown-only: called after all worker threads are joined. Never call from
/// the control thread — a pipeline may still be dereferencing a live set.
pub fn freeRetiredPolicySets() void {
    g_policy_set_mutex.lock();
    defer g_policy_set_mutex.unlock();
    // Free the currently published set too: this is shutdown-only, after
    // every worker has been joined, so no pointer can still be in flight.
    if (g_live_policy_set.load(.acquire)) |live| {
        g_live_policy_set.store(null, .release);
        live.deinit();
        std.heap.page_allocator.destroy(live);
    }
    for (g_retired_policy_sets.items) |set| {
        set.deinit();
        std.heap.page_allocator.destroy(set);
    }
    g_retired_policy_sets.clearRetainingCapacity();
}
pub var g_forensic_ring: ?*forensic.ForensicRing = null;
pub var g_pipeline_audit_id = std.atomic.Value(u64).init(0); // monotonic audit trail counter
pub var g_pep_request_id = std.atomic.Value(u64).init(0); // unique PEP request ID counter
pub var g_trace_id = std.atomic.Value(u64).init(0); // monotonic trace counter
pub var g_pep_available = std.atomic.Value(bool).init(false); // PEP availability for health check
// EVT-211: kernel WFP flow-telemetry health. The capture loop owns these;
// control/queue renders them so a missing provider read surface is a
// LABELED state, never a silent zero. Ordinals: see WfpProviderState.
pub const WfpProviderState = enum(u8) { unknown = 0, ok = 1, unavailable = 2 };
pub var g_wfp_provider_state = std.atomic.Value(u8).init(@intFromEnum(WfpProviderState.unknown));
pub var g_wfp_reads = std.atomic.Value(u64).init(0); // provider poll calls answered
pub var g_wfp_rows = std.atomic.Value(u64).init(0); // ring records submitted to the pipeline
pub var g_wfp_last_bytes = std.atomic.Value(u64).init(0); // bytes in the last answered read
// PHASE-6: network acquisition arbitration (capture/source_arbiter.zig).
// The WFP telemetry loop is the single writer of mode/reason; the control
// plane renders them in queue.stats. `shadow_rows` counts kernel records
// that were DRAINED but not submitted because the packet path owns
// ingress — evidence the kernel saw traffic Npcap did not deliver, never a
// silent drop. Ordinals: source_arbiter.Mode / source_arbiter.Reason.
pub var g_capture_mode = std.atomic.Value(u8).init(0); // 0 = undecided
pub var g_capture_reason = std.atomic.Value(u8).init(0);
pub var g_wfp_shadow_rows = std.atomic.Value(u64).init(0);
// EVT-230: kernel minifilter host-telemetry health (file/process events via
// \AegisMinifilterPort). The reader loop owns these; control/queue renders
// them so a driver-absent host shows a LABELED `unavailable` state, never a
// silent zero. rows>0 is the only "kernel file/process rows are flowing"
// claim; dropped is the KERNEL ring's own loss counter (never silent).
// Ordinals: same three-state shape as WfpProviderState.
pub const MinifilterState = enum(u8) { unknown = 0, ok = 1, unavailable = 2 };
pub var g_minifilter_state = std.atomic.Value(u8).init(@intFromEnum(MinifilterState.unknown));
pub var g_minifilter_reads = std.atomic.Value(u64).init(0); // READ_EVENTS pulls answered
pub var g_minifilter_rows = std.atomic.Value(u64).init(0); // kernel records submitted to the pipeline
pub var g_minifilter_last_bytes = std.atomic.Value(u64).init(0); // bytes in the last answered pull
pub var g_minifilter_dropped = std.atomic.Value(u64).init(0); // kernel ring DroppedEvents (polled)
pub var g_minifilter_pipeline_dropped = std.atomic.Value(u64).init(0); // rows rejected by shared EventQueue
/// Driver ring `TotalEvents` (GET_STATS slot 0): what the kernel says it wrote.
/// Compared with `g_events_received` it proves whether one callback can reach
/// the reader twice; records_read can never exceed this without duplication
/// below the callback.
pub var g_minifilter_ring_written = std.atomic.Value(u64).init(0);
/// Identity used for events originating from the verified daemon process.
/// Set during daemon startup; never use a fabricated all-capability mask.
pub var g_runtime_pid: u32 = 0;
/// Capability bitmask granted to the verified runtime service.
pub var g_runtime_capability_mask: u32 = 0;
pub var g_incidents_total = std.atomic.Value(u64).init(0); // real incident count from ThreatTracker
pub var g_incidents_open = std.atomic.Value(u64).init(0); // currently open incidents
pub var g_queue_drops = std.atomic.Value(u64).init(0); // events refused by queue admission (full or reserved-tail shed)
/// IDS-QUEUE-001: subset of g_queue_drops refused specifically because host
/// telemetry reached the reserved network tail. Exposed separately so an
/// operator can distinguish "queue actually full" from "network reserve
/// protected"; it never changes admission or health behavior by itself.
pub var g_reserved_tail_shed = std.atomic.Value(u64).init(0);
/// QLOSS-FAIRSHARE-001: host-source refusals caused by the per-source
/// occupancy cap rather than by a full queue. Counted in g_queue_drops too, so
/// health still degrades; this counter only names the cause.
pub var g_source_quota_shed = std.atomic.Value(u64).init(0);
/// DIAG-SHED-ATTR-001: place the per-source refusals in time and depth. A bare
/// total cannot answer whether the share was overrun by one burst or held over
/// by sustained pressure, and that distinction decides whether the fix belongs
/// in admission or in drain rate. First/last refusal (wall clock ms, 0 means
/// none yet in this process generation) and the deepest queue seen at a
/// refusal. Measurement only: no admission, budget or health behaviour changes.
pub var g_quota_shed_first_ms = std.atomic.Value(i64).init(0);
pub var g_quota_shed_last_ms = std.atomic.Value(i64).init(0);
pub var g_quota_shed_peak_depth = std.atomic.Value(u64).init(0);
/// QLOSS-CRITICAL-001: FIM events admitted because they target a protected
/// system tree. Exposed so an operator can see that the reserved slice is
/// actually carrying protection rather than sitting unused.
pub var g_critical_pushed = std.atomic.Value(u64).init(0);
/// ADR-0012 measurement gate: FIM observations probed for an exact duplicate
/// `(path, kind)` inside the same poll batch, how many of those repeated an
/// observation already seen in that batch, and how often the bounded probe
/// table filled (a full table under-reports duplicates, so it is counted).
/// Measurement only: no event is suppressed by these counters.
pub var g_fim_batch_records = std.atomic.Value(u64).init(0);
pub var g_fim_batch_duplicates = std.atomic.Value(u64).init(0);
/// PACE-MF-001: times the minifilter reader paused instead of overflowing its
/// own ingress share. A pause is not a loss; the kernel ring is the buffer and
/// its drop counter (`minifilter_ring_dropped`) is what proves that claim.
pub var g_fim_pace_waits = std.atomic.Value(u64).init(0);
pub var g_fim_batch_overflow = std.atomic.Value(u64).init(0);
/// ROOT-CAUSE-SOAK-FAIL-C01E809-20261130: FIM writes whose payload is one of
/// the daemon's own log files (core/log_paths.zig). They are not submitted to
/// the rule engine, so the alert/evidence write can never become the detection
/// that writes the next alert. Counted, never silent; the legacy System32
/// location is NOT exempt (a write there must still be detected).
pub var g_fim_self_filtered = std.atomic.Value(u64).init(0);
/// OBSERVABILITY-001: process-generation identity for counter-reset semantics.
/// Set once at daemon startup from the wall clock. All loss/shed atomics in
/// this module reset at process start; a change in this value between a soak
/// baseline and its delta proves the process restarted, so the delta must be
/// invalidated. This is a PROCESS token, NOT an OS boot id (no durable source
/// exists in-tree) — named honestly so readers do not over-claim.
pub var g_process_generation_ms = std.atomic.Value(u64).init(0);
/// OBSERVABILITY-001: times the Nose pipe reader paused instead of overflowing
/// its Npcap ingress share (bounded, mirrors PACE-MF-001). A pause is not a
/// loss; the pipe is the buffer and `nose_frames_dropped` proves any real loss.
pub var g_nose_pace_waits = std.atomic.Value(u64).init(0);

// OBSERVABILITY-001: bounded per-rule fire counts. Direct-mapped so memory is
// fixed (no unbounded map under rule hot-reload). Collisions are counted, never
// merged into another rule's count, so a slot never over-claims a rule's rate.
pub const RULE_FIRE_SLOTS: usize = 256;
pub var g_rule_fire_ids = [_]std.atomic.Value(u32){std.atomic.Value(u32).init(0)} ** RULE_FIRE_SLOTS;
pub var g_rule_fire_counts = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** RULE_FIRE_SLOTS;
pub var g_rule_fire_collisions = std.atomic.Value(u64).init(0);

/// Record one Zig detection for a rule id. Called only at the authoritative
/// detection sites in event_processor; upstream-reported rule ids never reach
/// it (ADR-0001). rule_id 0 (non-detection) is a no-op.
pub fn recordRuleFire(rule_id: u32) void {
    if (rule_id == 0) return;
    const slot = @as(usize, rule_id & (RULE_FIRE_SLOTS - 1));
    const id_slot = &g_rule_fire_ids[slot];
    var observed = id_slot.load(.acquire);
    if (observed == 0) {
        if (id_slot.cmpxchgStrong(0, rule_id, .acq_rel, .acquire)) |current| {
            observed = current;
        } else {
            observed = rule_id;
        }
    }
    if (observed == rule_id) {
        _ = g_rule_fire_counts[slot].fetchAdd(1, .monotonic);
    } else {
        _ = g_rule_fire_collisions.fetchAdd(1, .monotonic);
    }
}

/// Batches the native `ReadDirectoryChangesW` sessions lost to a directory
/// buffer overflow (ERROR_NOTIFY_ENUM_DIR / zero-byte completion). Distinct
/// from `g_fim_batch_overflow`, which counts the duplicate probe's own table
/// filling up. This one is real discarded telemetry and never increments a
/// drop path silently.
pub var g_fim_native_overflow = std.atomic.Value(u64).init(0);
/// The same probe split by ingress path, because the fix (coalesce where the
/// duplicates actually are) needs to know which sensor produced them: the
/// minifilter pull (`\AegisMinifilterPort`, file-create records) or the
/// ReadDirectoryChangesW poll batch.
pub var g_fim_minifilter_batch_records = std.atomic.Value(u64).init(0);
pub var g_fim_minifilter_batch_duplicates = std.atomic.Value(u64).init(0);
pub var g_fim_poll_batch_records = std.atomic.Value(u64).init(0);
pub var g_fim_poll_batch_duplicates = std.atomic.Value(u64).init(0);
/// Repeat observations under a coalescing identity that keeps attribution:
/// (path, kind, pid) instead of (path, kind). The gap between this and the
/// raw duplicate count is the volume a coalescer would have to sacrifice
/// process attribution to remove - the fact ADR-0012 actually needs.
pub var g_fim_batch_duplicates_per_pid = std.atomic.Value(u64).init(0);
pub var g_fim_minifilter_batch_duplicates_per_pid = std.atomic.Value(u64).init(0);
/// Repeats that also share the kernel timestamp, i.e. the same callback
/// delivered twice rather than the same path opened twice. Non-zero here
/// means duplication exists below the driver callback, which coalescing
/// would hide rather than fix.
pub var g_fim_minifilter_batch_duplicates_same_ts = std.atomic.Value(u64).init(0);
/// OBSERVABILITY-001 (issue #44): events popped from the queue whose
/// `processEvent` call returned an error. Defensive only — `processEvent` is
/// infallible today, so this stays at 0 until an error path is introduced.
/// Instrumented now so that catch can never become a silent loss later.
pub var g_pipeline_processing_errors = std.atomic.Value(u64).init(0);
/// P4-F6 (issue #44): detector calls that return an error are counted here and
/// the event continues through the remaining stages. These are DETECTION
/// DEGRADATION counters, not event-loss counters: no `data_loss_observed`
/// comparison consumes them. They are exposed in `detector_degradation`.
pub var g_correlator_observe_errors = std.atomic.Value(u64).init(0);
pub var g_anomaly_observe_errors = std.atomic.Value(u64).init(0);
pub var g_threat_tracker_observe_errors = std.atomic.Value(u64).init(0);
// Canonical Go Nose -> Zig reader counters. These are deliberately separate
// from process liveness: RUNNING does not imply that the data plane is active.
pub var g_nose_connected = std.atomic.Value(bool).init(false);
pub var g_nose_frames_read = std.atomic.Value(u64).init(0);
pub var g_nose_frames_rejected = std.atomic.Value(u64).init(0);
pub var g_nose_frames_submitted = std.atomic.Value(u64).init(0);
/// Nose frames that reach the reader but are never admitted as events. Real
/// causes, all exclusive: framing reject (resync/drain), aborted payload read,
/// post-decode shape refusal, producer-identity refusal, and queue-capacity
/// refusal. `nose_frames_rejected` is a separate decode failure, not a drop.
/// The five cause counters below are DIAGNOSTIC SUBSETS of this total; never
/// add them to soak LOSS_COUNTERS.
pub var g_nose_frames_dropped = std.atomic.Value(u64).init(0);
pub var g_nose_frames_dropped_framing = std.atomic.Value(u64).init(0);
pub var g_nose_frames_dropped_midframe = std.atomic.Value(u64).init(0);
pub var g_nose_frames_dropped_shape = std.atomic.Value(u64).init(0);
pub var g_nose_frames_dropped_identity = std.atomic.Value(u64).init(0);
pub var g_nose_frames_dropped_capacity = std.atomic.Value(u64).init(0);

/// The single authority for a Nose frame drop. Every reader branch calls this
/// once, so the total and exactly one cause counter move in the same operation.
pub const NoseDropCause = enum { framing, midframe, shape, identity, capacity };

pub fn recordNoseFrameDrop(cause: NoseDropCause) void {
    _ = g_nose_frames_dropped.fetchAdd(1, .monotonic);
    switch (cause) {
        .framing => _ = g_nose_frames_dropped_framing.fetchAdd(1, .monotonic),
        .midframe => _ = g_nose_frames_dropped_midframe.fetchAdd(1, .monotonic),
        .shape => _ = g_nose_frames_dropped_shape.fetchAdd(1, .monotonic),
        .identity => _ = g_nose_frames_dropped_identity.fetchAdd(1, .monotonic),
        .capacity => _ = g_nose_frames_dropped_capacity.fetchAdd(1, .monotonic),
    }
}
/// VISIBILITY-001: Nose frames drained (not submitted) because the operator
/// selected kernel-primary ingress. A visible shadow count, never a silent
/// loss: distinct from `g_nose_frames_dropped` (the admission/loss counter).
pub var g_nose_shadow_frames = std.atomic.Value(u64).init(0);
pub var g_nose_pipe_errors = std.atomic.Value(u64).init(0);
pub var g_nose_last_event_id = std.atomic.Value(u64).init(0);
pub var g_nose_duplicate_event_ids = std.atomic.Value(u64).init(0);
pub var g_nose_non_monotonic_event_ids = std.atomic.Value(u64).init(0);
// V3-PRODUCER-IDENTITY-001: v3 tuple enforcement counters. These are separate
// from the legacy event_id counters above: a reused event_id under a NEW
// restart generation is not a duplicate producer observation.
pub var g_nose_producer_invalid = std.atomic.Value(u64).init(0);
pub var g_nose_producer_duplicate = std.atomic.Value(u64).init(0);
pub var g_nose_producer_regression = std.atomic.Value(u64).init(0);
pub var g_nose_producer_gap = std.atomic.Value(u64).init(0);
pub var g_nose_producer_evictions = std.atomic.Value(u64).init(0);
pub var g_nose_last_capture_sequence = std.atomic.Value(u64).init(0);
pub var g_nose_last_producer_epoch = std.atomic.Value(u32).init(0);
pub var g_nose_last_producer_generation = std.atomic.Value(u32).init(0);
pub var g_nose_last_interface_id = std.atomic.Value(u32).init(0);
/// CTRL-002: monotonic epoch-ms of the last processed event. 0 means no event
/// has been processed yet. Exposed through the control plane so
/// `last_event_ms` in RUNTIME_CONTRACT.md §4.1 is real data, never a placeholder.
pub var g_last_event_ms = std.atomic.Value(i64).init(0);

/// CTRL-002: per-source last-event epoch-ms stamps (source ordinal -> time).
/// One atomic store per processed event. healthJson projects these onto the
/// owning subsystem so a live subsystem reports a real `last_event_ms`
/// instead of the placeholder 0 it used to emit for every subsystem.
pub const SOURCE_STAMP_SLOTS: usize = 256;
pub var g_last_event_ms_by_source = [_]std.atomic.Value(i64){std.atomic.Value(i64).init(0)} ** SOURCE_STAMP_SLOTS;

pub fn noteSourceEvent(source_ordinal: u8, now_ms: i64) void {
    if (source_ordinal < SOURCE_STAMP_SLOTS) {
        g_last_event_ms_by_source[source_ordinal].store(now_ms, .monotonic);
    }
}

/// §4.1 wire conformance (EVT-222): on the wire `last_event_ms` is the AGE
/// (ms since the last processed event), never an absolute timestamp. The
/// stored value above is epoch-ms, so every emitter converts at emit time
/// through this helper (the Python brain and the nids_main probe already
/// emit ages; the two control-plane emitters leaked epoch-ms).
pub fn lastEventAgeMs(last_ms: i64, now_ms: i64) i64 {
    if (last_ms <= 0 or now_ms <= last_ms) return 0;
    return now_ms - last_ms;
}

test "lastEventAgeMs: §4.1 age semantics, clamped (EVT-222)" {
    try std.testing.expectEqual(@as(i64, 0), lastEventAgeMs(0, 1_000)); // nothing yet
    try std.testing.expectEqual(@as(i64, 0), lastEventAgeMs(1_000, 1_000)); // just now
    try std.testing.expectEqual(@as(i64, 250), lastEventAgeMs(1_000, 1_250)); // 250ms ago
    try std.testing.expectEqual(@as(i64, 0), lastEventAgeMs(2_000, 1_500)); // skew -> 0
    try std.testing.expectEqual(@as(i64, 0), lastEventAgeMs(-7, 1_000)); // defensive
}

test "OBSERVABILITY-001 recordRuleFire is bounded and collisions are honest" {
    // Use slot 1 with two ids that map to it: 0xF0000001 and 0xF0000101.
    const slot: usize = 1;
    g_rule_fire_ids[slot].store(0, .release);
    g_rule_fire_counts[slot].store(0, .release);
    const collisions_before = g_rule_fire_collisions.load(.monotonic);

    recordRuleFire(0); // non-detection: no-op
    recordRuleFire(0xF0000001);
    recordRuleFire(0xF0000001);
    try std.testing.expectEqual(@as(u32, 0xF0000001), g_rule_fire_ids[slot].load(.acquire));
    try std.testing.expectEqual(@as(u64, 2), g_rule_fire_counts[slot].load(.acquire));

    // A different id on the same slot increments collisions, NOT the count.
    recordRuleFire(0xF0000101);
    try std.testing.expectEqual(@as(u64, 2), g_rule_fire_counts[slot].load(.acquire));
    try std.testing.expectEqual(collisions_before + 1, g_rule_fire_collisions.load(.monotonic));
}

/// Process boot identity (BOOT-ID-001). Every counter in this module is
/// per-boot and in-memory: a restart starts a new epoch. A reader that
/// computes deltas MUST reset its baseline when `bootId()` changes or when
/// a counter decreases. 0 means "not stamped yet"; `bootId()` stamps on
/// first read so no surface can publish an unlabeled 0.
pub var g_boot_id = std.atomic.Value(u64).init(0);
pub var g_boot_started_ms = std.atomic.Value(i64).init(0);

/// Stamp the boot identity once. The first caller wins, so a later call
/// (test harness, reload path) can never re-baseline live counters.
pub fn initBootIdentity() void {
    if (g_boot_id.load(.acquire) != 0) return;
    const now_ns: u128 = @bitCast(std.time.nanoTimestamp());
    g_boot_started_ms.store(std.time.milliTimestamp(), .release);
    // Truncated nanoseconds: unique per process start on this host and
    // never 0, so 0 keeps meaning "unstamped".
    g_boot_id.store(@as(u64, @truncate(now_ns)) | 1, .release);
}

/// Boot id for this process, stamped on first use.
pub fn bootId() u64 {
    initBootIdentity();
    return g_boot_id.load(.acquire);
}

/// Wall-clock milliseconds at the boot stamp (0 before the first stamp).
pub fn bootStartedMs() i64 {
    initBootIdentity();
    return g_boot_started_ms.load(.acquire);
}

/// Milliseconds since the boot stamp, clamped at 0.
pub fn uptimeMs() i64 {
    const started = bootStartedMs();
    if (started == 0) return 0;
    return @max(@as(i64, 0), std.time.milliTimestamp() - started);
}

/// Delta between two samples of one counter. Returns null when the samples
/// belong to different boots or the counter went backwards, which is the
/// caller's signal to re-baseline instead of publishing a negative delta.
pub fn counterDelta(prev_boot: u64, cur_boot: u64, prev: u64, cur: u64) ?u64 {
    if (prev_boot != cur_boot or cur < prev) return null;
    return cur - prev;
}

test "boot identity: stamped once, nonzero, stable, delta re-baselines (BOOT-ID-001)" {
    initBootIdentity();
    const first = bootId();
    try std.testing.expect(first != 0);
    try std.testing.expectEqual(first, bootId()); // idempotent, first writer wins
    try std.testing.expect(bootStartedMs() > 0);
    try std.testing.expect(uptimeMs() >= 0);
    // Same boot and forward progress: a real delta.
    try std.testing.expectEqual(@as(?u64, 7), counterDelta(first, first, 10, 17));
    // A different boot or a backwards counter must not yield a delta.
    try std.testing.expectEqual(@as(?u64, null), counterDelta(first, first + 1, 10, 17));
    try std.testing.expectEqual(@as(?u64, null), counterDelta(first, first, 17, 10));
}

// PATCH-14: Rules reload mechanism.
// The pipeline thread reads the active AC automaton pointer; the control
// pipe thread rebuilds a new AC and swaps the pointer atomically.
pub var g_active_ac: ?*sig.AhoCorasick = null;
pub var g_ac_mutex: std.Thread.Mutex = .{};

/// RULE-LAYER-SCOPE-001: one automaton per rule layer.
///
/// Before this, every non-L4 rule went into one automaton and every payload was
/// matched against all of it, so TLS or HTTP bytes containing `IEX` were tagged
/// with a KERNEL_PROCESS rule id. The layers are separate now and the pipeline
/// picks one by the event's own source. `g_active_ac` stays as the network
/// automaton for readers that predate the split (and for the single-AC tests).
pub const RuleLayer = enum(u8) { network = 0, kernel_file = 1, kernel_process = 2, l2_pipe = 3 };
pub const RULE_LAYER_COUNT: usize = 4;
pub var g_layer_ac: [RULE_LAYER_COUNT]?*sig.AhoCorasick = .{ null, null, null, null };
pub var g_layer_rule_count: [RULE_LAYER_COUNT]u32 = .{ 0, 0, 0, 0 };
/// True after the first atomic layered-ruleset swap; guarded by g_ac_mutex.
/// Before that point, legacy single-AC callers may still use g_active_ac.
pub var g_layered_rules_active: bool = false;
/// Payload bytes that arrived from a source with no matching layer. Counted,
/// never silently matched against some other layer's rules.
pub var g_ac_skipped_unknown_source = std.atomic.Value(u64).init(0);
/// Payload-bearing events skipped because their configured layer AC failed to
/// build after layered mode became active. Counted, never silently matched
/// against another layer's automaton.
pub var g_ac_skipped_unavailable_layer = std.atomic.Value(u64).init(0);

// L4 predicate rules (layer=="L4") loaded from the same Rules.json as the
// AC. The reload path swaps this table and g_active_ac under g_ac_mutex so
// the pipeline never observes a half-updated rule set. Fixed size: the
// catalog has three L4 rules today; a larger set is a deliberate limit, not
// silent truncation (rule_loader records a named skip past MAX_RULES).
pub var g_l4_rules: [l4.MAX_RULES]l4.Rule = l4.empty_rules;
pub var g_l4_rule_count: usize = 0;

// L4 rate/window state. One consumer observes; g_l4_rate_mutex serializes
// that observer with rules.reload, which resets the table when the catalog
// changes (a threshold from an old rule must never suppress a new rule).
pub var g_l4_rate: l4.RateTracker = .{};
pub var g_l4_rate_mutex: std.Thread.Mutex = .{};

// PATCH-29/30/31: Reliability globals (initialized by daemon.zig)
pub var g_wd: watchdog.ReliabilityWatchdog = undefined;
pub var g_fi: fault.FaultInjector = undefined;
pub var g_perf: hist.PerfTracker = .{};
pub var g_perf_mutex: std.Thread.Mutex = .{};
/// GAP-015: guards PerfTracker.observe (pipeline consumer) against
/// PerfTracker.snapshot (control-plane readers). The consumer previously
/// raced any reader over plain u64 bins; one uncontended mutex per event
/// is ~ns against a ~ms service budget. daemon.zig re-inits g_perf at
/// startup as before; the zero value keeps unit-test contexts valid.

// WD-BEAT-049: one cached watchdog slot per self-beating worker. pop
// via state.g_wd.beatLazy(&slot, kind, name) from the worker loop only —
// never from unit tests (g_wd is undefined until the daemon inits it).
// nose (blocked reads) and pipe_monitor (10s sweeps) are intentionally
// absent: their cadence exceeds the 5s watchdog timeout, so beating there
// would false-positive. They need per-thread timeouts (follow-up slice).
pub var g_wd_sensor_slot: ?usize = null;
pub var g_wd_etw_slot: ?usize = null;
pub var g_wd_fim_slot: ?usize = null;
pub var g_wd_registry_slot: ?usize = null;
/// XDR-005-A: host_net is an advisory telemetry source; it beats the generic
/// host-telemetry watchdog from its own loop and is not part of the startup
/// readiness barrier.
pub var g_wd_hostnet_slot: ?usize = null;

test "POLICY-MUTATE-001: gate suppresses only the evidence verdict" {
    const prev = g_policy_evaluation_enabled.load(.acquire);
    defer g_policy_evaluation_enabled.store(prev, .release);

    var fallback = policy_ir.PolicySet.init(std.testing.allocator);
    defer fallback.deinit();

    g_policy_evaluation_enabled.store(true, .release);
    try std.testing.expectEqual(&fallback, effectivePolicySet(&fallback).?);

    // Disabling the verdict must not remove the caller's rule set: detection
    // keeps its own match path, it only loses the evidence label.
    g_policy_evaluation_enabled.store(false, .release);
    try std.testing.expect(effectivePolicySet(&fallback) == null);
    try std.testing.expectEqual(@as(usize, 0), fallback.policies.items.len);
}

test "POLICY-MUTATE-001: publish swaps the live set, retires the old one" {
    // Single-threaded proof of the lifetime contract: two sets are published,
    // the first is retired (still valid), and both are released only by the
    // shutdown-only cleaner. No set is freed while a pointer is published.
    const gen_before = g_policy_set_generation.load(.acquire);
    defer {
        freeRetiredPolicySets();
        g_policy_evaluation_enabled.store(true, .release);
    }
    g_policy_evaluation_enabled.store(true, .release);

    var fallback = policy_ir.PolicySet.init(std.testing.allocator);
    defer fallback.deinit();

    const first = std.heap.page_allocator.create(policy_ir.LoadedPolicySet) catch unreachable;
    first.* = policy_ir.LoadedPolicySet{ .ps = policy_ir.PolicySet.init(std.heap.page_allocator) };
    const second = std.heap.page_allocator.create(policy_ir.LoadedPolicySet) catch unreachable;
    second.* = policy_ir.LoadedPolicySet{ .ps = policy_ir.PolicySet.init(std.heap.page_allocator) };

    try std.testing.expectEqual(&fallback, effectivePolicySet(&fallback).?);
    publishPolicySet(first);
    try std.testing.expectEqual(&first.ps, effectivePolicySet(&fallback).?);
    try std.testing.expectEqual(gen_before + 1, g_policy_set_generation.load(.acquire));

    publishPolicySet(second);
    try std.testing.expectEqual(&second.ps, effectivePolicySet(&fallback).?);
    try std.testing.expectEqual(gen_before + 2, g_policy_set_generation.load(.acquire));
    // Retired set is still readable: no use-after-free on the old pointer.
    try std.testing.expectEqual(@as(usize, 0), first.ps.policies.items.len);
    try std.testing.expectEqual(@as(usize, 0), second.ps.policies.items.len);

    freeRetiredPolicySets();
    try std.testing.expect(g_live_policy_set.load(.acquire) == null);
    try std.testing.expectEqual(&fallback, effectivePolicySet(&fallback).?);
}

test "issue #44 nose drop causes are exclusive and sum to the total" {
    const saved = .{
        g_nose_frames_dropped.load(.acquire),
        g_nose_frames_dropped_framing.load(.acquire),
        g_nose_frames_dropped_midframe.load(.acquire),
        g_nose_frames_dropped_shape.load(.acquire),
        g_nose_frames_dropped_identity.load(.acquire),
        g_nose_frames_dropped_capacity.load(.acquire),
    };
    defer {
        g_nose_frames_dropped.store(saved[0], .monotonic);
        g_nose_frames_dropped_framing.store(saved[1], .monotonic);
        g_nose_frames_dropped_midframe.store(saved[2], .monotonic);
        g_nose_frames_dropped_shape.store(saved[3], .monotonic);
        g_nose_frames_dropped_identity.store(saved[4], .monotonic);
        g_nose_frames_dropped_capacity.store(saved[5], .monotonic);
    }

    recordNoseFrameDrop(.framing);
    recordNoseFrameDrop(.midframe);
    recordNoseFrameDrop(.shape);
    recordNoseFrameDrop(.identity);
    recordNoseFrameDrop(.capacity);

    try std.testing.expectEqual(saved[0] + 5, g_nose_frames_dropped.load(.acquire));
    try std.testing.expectEqual(saved[1] + 1, g_nose_frames_dropped_framing.load(.acquire));
    try std.testing.expectEqual(saved[2] + 1, g_nose_frames_dropped_midframe.load(.acquire));
    try std.testing.expectEqual(saved[3] + 1, g_nose_frames_dropped_shape.load(.acquire));
    try std.testing.expectEqual(saved[4] + 1, g_nose_frames_dropped_identity.load(.acquire));
    try std.testing.expectEqual(saved[5] + 1, g_nose_frames_dropped_capacity.load(.acquire));
}
