//! Daemon orchestration for the AEGIS NIDS runtime.
//!
//! Extracted from main.zig during the god-file refactor (REBUILD-006).
//! runDaemon() owns the full startup sequence:
//!   1. Diagnostics + security self-check + capability probe
//!   2. Core subsystems (arena, forensic ring, watchdog, perf, fault inject)
//!   3. Detection engine (Aho-Corasick rules + policies.json)
//!   4. PEP + action dispatcher
//!   5. Bridges (WFP IOCTL / C++ IPC / Rust Shield / UDP Brain) + pipe sensor
//!   6. Worker threads (pipeline, Npcap, ETW, FIM, registry)
//!   7. Control pipe server until shutdown

const std = @import("std");
const builtin = @import("builtin");
// SLICE-C-LAB: build-option module wired in build.zig (exe graph only).
const build_options = @import("build_options");
const event = @import("contract/event.zig");
const manifest = @import("contract/runtime_manifest.zig");
const diag = @import("core/diagnostics.zig");
const mem = @import("core/memory_pool.zig");
const flow = @import("capture/flow_table.zig");
const npcap = @import("capture/npcap_adapter.zig");
const sig = @import("detection/signature_engine.zig");
const anom = @import("detection/anomaly_detector.zig");
const tracker = @import("detection/threat_tracker.zig");
const xdr_runtime = @import("xdr/xdr_runtime.zig");
const policy = @import("policy/policy_ir.zig");
const policy_plane = @import("policy/policy_plane.zig");
const policy_signing = @import("policy/policy_signing.zig");
const pep = @import("policy/pep_bindings.zig");
const forensic = @import("forensic/forensic_pipeline.zig");
const siem_mod = @import("forensic/siem_forwarder.zig");
const dispatcher = @import("policy/action_dispatcher.zig");
const watchdog = @import("reliability/watchdog.zig");
const sec_check = @import("reliability/security_check.zig");
const fault = @import("reliability/fault_injection.zig");

// REBUILD-003: Legacy core bridge layer (WFP IOCTL / C++ IPC / Rust Shield / UDP Brain)
const bridge_init = @import("core/bridge_init.zig");
const legacy_capture = @import("core/nids_capture.zig");

// PATCH-20: Windows Data Plane adapters (Phase 3)
// S2-03: no injection-detector import here on purpose. The T1055 detector in
// detection/injection_detector.zig is complete and unit-tested, but this daemon
// has no producer for it: the ETW session parses process/file/registry
// providers into IpcEvents and never builds an InjectionEvent (process-open,
// thread-create, VirtualAllocEx, image-load), so constructing the detector here
// only implied a capability that never ran. Construction returns when a real
// producer is wired; tests/security/test_capability_claims.py fails if the
// detector comes back without an ingest() call site.
const host_net = @import("windows/host_net.zig");

// Refactored modules (this extraction)
const state = @import("pipeline/runtime_state.zig");
const runtime_identity = @import("core/runtime_identity.zig");
const rule_loader = @import("pipeline/rule_loader.zig");
const runtime_paths = @import("core/runtime_paths.zig");
const processor = @import("pipeline/event_processor.zig");
const corr_mod = @import("detection/correlator.zig");
const telemetry = @import("pipeline/telemetry_threads.zig");
const nose_reader = @import("capture/nose_pipe_reader.zig");
const nose_supervisor = @import("capture/nose_supervisor.zig");
const wfp_telemetry = @import("capture/wfp_telemetry.zig");
const source_arbiter = @import("capture/source_arbiter.zig");
const minifilter_reader = @import("capture/minifilter_reader.zig");
const pipe_monitor = @import("capture/pipe_monitor.zig");
const packet_callback = @import("pipeline/packet_callback.zig");
const event_queue = @import("pipeline/event_queue.zig");
const service = @import("platform/win32_service.zig");
const control = @import("platform/win32_pipe.zig");
const federation_uplink = @import("federation/cluster_uplink.zig");

const SERVICE_RUNNING: u32 = 0x00000004;
const runtime_sm = @import("control.zig").state_machine;
extern "kernel32" fn GetCurrentProcessId() std.os.windows.DWORD;

fn directNpcapSelectorsAllowed(lab_selector: []const u8, nose_selector: ?[]const u8) bool {
    const nose = nose_selector orelse return false;
    return npcap.interfaceSelectorsDisjoint(lab_selector, nose);
}

test "direct Npcap requires an explicitly disjoint Go Nose selector" {
    try std.testing.expect(!directNpcapSelectorsAllowed("VMnet1", null));
    try std.testing.expect(!directNpcapSelectorsAllowed("VMnet1", "VMnet1"));
    try std.testing.expect(directNpcapSelectorsAllowed("VMnet1", "Ethernet 2"));
}

/// PHASE-1: the daemon owns every worker handle it creates. Control handlers
/// may request a transition, but only this supervisor can signal, join, and
/// complete the transition after all workers have terminated.
const RuntimeSupervisor = struct {
    pipeline: ?std.Thread = null,
    sensor: ?std.Thread = null,
    nose_reader: ?std.Thread = null,
    /// SENSOR-SUPERVISE-001: owns the Go sensor's lifetime (spawn/restart).
    nose_supervisor: ?std.Thread = null,
    wfp_telemetry: ?std.Thread = null,
    minifilter: ?std.Thread = null,
    /// READY-PROMOTION-001 lifecycle sampler.
    lifecycle: ?std.Thread = null,
    direct_capture: ?std.Thread = null,
    etw: ?std.Thread = null,
    fim: ?std.Thread = null,
    registry: ?std.Thread = null,
    hostnet: ?std.Thread = null,
    pipe_monitor: ?std.Thread = null,

    pub fn requestStop(_: *RuntimeSupervisor) void {
        state.g_stop_requested.store(true, .release);
        bridge_init.requestShutdown();
    }

    pub fn shutdown(self: *RuntimeSupervisor) void {
        self.requestStop();
        // PATCH-CONTROLPIPE-BOUNDED-STOP-001 (issue #72): join in reverse
        // startup order, BOUNDED per worker. A worker parked in an
        // uncancelable synchronous syscall (stalled pipe client, blocking
        // device read) must not hold STOPPED hostage to the SCM's 90 s
        // budget — reproduced live on the deployed bc213cc bundle (service
        // still Running at 90.2 s, 18 threads parked). A worker that exits
        // inside its budget is joined normally; a wedged one is detached
        // with an honest WARN naming it — the OS reclaims everything at
        // process exit, which follows immediately. Worst case
        // 13 × WORKER_STOP_BUDGET_MS < 60 s, inside the 90 s SCM budget.
        var abandoned: u32 = 0;
        if (!joinBounded(&self.registry, "registry")) abandoned += 1;
        if (!joinBounded(&self.hostnet, "hostnet")) abandoned += 1;
        if (!joinBounded(&self.pipe_monitor, "pipe_monitor")) abandoned += 1;
        if (!joinBounded(&self.fim, "fim")) abandoned += 1;
        if (!joinBounded(&self.etw, "etw")) abandoned += 1;
        // The sensor we launched is a child of this runtime; end it before
        // joining the supervisor that is blocked in wait().
        nose_supervisor.terminateChild();
        if (!joinBounded(&self.nose_supervisor, "nose_supervisor")) abandoned += 1;
        if (!joinBounded(&self.nose_reader, "nose_reader")) abandoned += 1;
        if (!joinBounded(&self.wfp_telemetry, "wfp_telemetry")) abandoned += 1;
        if (!joinBounded(&self.lifecycle, "lifecycle")) abandoned += 1;
        if (!joinBounded(&self.minifilter, "minifilter")) abandoned += 1;
        if (!joinBounded(&self.direct_capture, "direct_capture")) abandoned += 1;
        if (!joinBounded(&self.sensor, "sensor")) abandoned += 1;
        if (!joinBounded(&self.pipeline, "pipeline")) abandoned += 1;
        if (abandoned > 0) {
            diag.warn("shutdown abandoned {d} wedged worker(s); the OS reclaims their resources at process exit", .{abandoned});
        }
        // SIEM drain runs on the pipeline thread (same-thread discipline);
        // only flush when the pipeline actually released — a wedged pipeline
        // thread must not be raced by a drain from here.
        if (self.pipeline == null) {
            siem_mod.flush();
            siem_mod.shutdown();
        }
        // STOPPED is the postcondition of the bounded stop budget. Workers
        // abandoned above are parked in syscalls nothing in-process can
        // cancel; naming them in the log is the honest record.
        runtime_sm.g_runtime.transition(.stopped);
    }
};

/// Per-worker stop budget. 13 workers × 4 s = 52 s worst case, inside the
/// SCM's 90 s between STOP_PENDING and STOPPED.
const WORKER_STOP_BUDGET_MS: u32 = 4_000;

/// Wait up to WORKER_STOP_BUDGET_MS for a worker thread to exit. Released
/// workers are joined (resources freed); wedged ones are detached with an
/// honest WARN naming the worker — joining is exactly the unbounded wait
/// issue #72 removes. Returns true when released, false when detached.
fn joinBounded(slot: *?std.Thread, name: []const u8) bool {
    const thread = slot.* orelse return true;
    slot.* = null;
    const handle = thread.getHandle();
    const released = blk: {
        std.os.windows.WaitForSingleObjectEx(handle, WORKER_STOP_BUDGET_MS, false) catch |err| switch (err) {
            error.WaitTimeOut => break :blk false,
            else => {
                // WAIT_FAILED / unexpected: treat as unknown state; joining
                // would be the unbounded call this patch removes. Detach.
                break :blk false;
            },
        };
        break :blk true;
    };
    if (released) {
        thread.join();
        return true;
    }
    diag.warn("worker '{s}' did not exit within {d} ms (parked in an uncancelable syscall?); detaching — the OS reclaims it at process exit", .{ name, WORKER_STOP_BUDGET_MS });
    thread.detach();
    return false;
}

/// Read AEGIS_SIEM_* environment into a forwarder config. Returns null
/// (forwarder stays uninitialized) unless AEGIS_SIEM=1/on/true.
fn initSiemFromEnv() void {
    const enabled_raw = std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_SIEM") catch return;
    defer std.heap.page_allocator.free(enabled_raw);
    const enabled = std.ascii.eqlIgnoreCase(enabled_raw, "1") or
        std.ascii.eqlIgnoreCase(enabled_raw, "true") or
        std.ascii.eqlIgnoreCase(enabled_raw, "on");
    if (!enabled) return;

    var config = siem_mod.SiemConfig{ .enabled = true };
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_SIEM_TRANSPORT") catch null) |t| {
        defer std.heap.page_allocator.free(t);
        if (siem_mod.Transport.fromString(t)) |tr| config.transport = tr;
    }
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_SIEM_FORMAT") catch null) |f| {
        defer std.heap.page_allocator.free(f);
        if (siem_mod.OutputFormat.fromString(f)) |fmt| config.format = fmt;
    }
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_SIEM_ENDPOINT") catch null) |e| {
        defer std.heap.page_allocator.free(e);
        // Daemon-lifetime intentional retain: the singleton outlives this
        // scope, so the endpoint string is duplicated, never borrowed.
        if (e.len > 0) config.endpoint = std.heap.page_allocator.dupe(u8, e) catch config.endpoint;
    }
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_SIEM_DEST") catch null) |d| {
        defer std.heap.page_allocator.free(d);
        if (d.len > 0) config.destination = std.heap.page_allocator.dupe(u8, d) catch config.destination;
    }
    siem_mod.init(std.heap.page_allocator, config);
    diag.info("[SIEM] forwarder enabled transport={s} format={s} dest={s}", .{
        config.transport.toString(), config.format.toString(), config.destination,
    });
}

fn publishPipeObservation(observation: pipe_monitor.PipeObservation, payload: []const u8) bool {
    var ev = event.IpcEvent.init(.signature_match);
    ev.source = .capture_pipe_monitor;
    ev.event_id = event.nextEventId();
    ev.trace_id = ev.event_id;
    ev.severity = .warning;
    ev.timestamp_ns = observation.timestamp_ns;
    ev.payload_len = observation.payload_len;
    ev.payload_hash = observation.payload_hash;
    return event_queue.pushEvent(ev, payload);
}

// RB013-LOG: service mode previously installed only a stderr sink, so
// confirmed-quarantine diagnostic lines (pep=quarantine confirmed=true,
// action=QUARANTINED_CONFIRMED) died with the process and the service
// diagnostic stream stayed empty. installDiagnosticFileSink tees the stream
// into a persisted file under <exe_dir>/../logs (install layout:
// runtime\..\logs; dev layout: zig-out\..\logs). dir_override exists for
// tests and lab harnesses. Failure is fail-open: the stream stays on stderr
// only and the daemon keeps running.
var g_diag_file_sink: ?diag.FileSink = null;
var g_diag_tee: ?diag.TeeSink = null;

pub fn installDiagnosticFileSink(alloc: std.mem.Allocator, dir_override: ?[]const u8) bool {
    const dir = dir_override orelse blk: {
        const exe_dir = std.fs.selfExeDirPathAlloc(alloc) catch return false;
        defer alloc.free(exe_dir);
        break :blk std.fs.path.join(alloc, &.{ exe_dir, "..", "logs" }) catch return false;
    };
    defer if (dir_override == null) alloc.free(dir);
    std.fs.cwd().makePath(dir) catch return false;
    const path = std.fs.path.join(alloc, &.{ dir, "aegis-daemon-diagnostic.log" }) catch return false;
    defer alloc.free(path);
    g_diag_file_sink = diag.FileSink.init(path) catch return false;
    g_diag_tee = diag.TeeSink.init(diag.StderrSink.init(), g_diag_file_sink.?.sink());
    diag.Logger.setSink(g_diag_tee.?.sink());
    return true;
}

/// READY-PROMOTION-001: the lifecycle is sampled on a timer, not once at
/// startup. Before this, a bridge that became ready a second after init left the
/// process reporting DEGRADED until the next restart, while the health contract
/// derived from live facts said RUNNING -- two answers from one runtime.
///
/// The promotion rule itself lives in RuntimeState.reconcileLifecycle; this loop
/// only supplies the facts and the clock, so there is no second authority.
fn lifecycleLoop(stop: *const std.atomic.Value(bool)) void {
    var last_dropped = state.g_nose_frames_dropped.load(.acquire);
    while (!stop.load(.acquire)) {
        std.time.sleep(5 * std.time.ns_per_s);
        if (stop.load(.acquire)) break;
        const dropped = state.g_nose_frames_dropped.load(.acquire);
        const facts = runtime_sm.RuntimeState.LifecycleFacts{
            .pipeline_ready = state.g_pipeline_ready.load(.acquire),
            .pipeline_failed = (state.workerFailureMask() & 0x01) != 0,
            .bridge_ready = bridge_init.allActive(),
            // P4-F7: lifecycle uses FRESH loss since the previous sample,
            // while health uses the cumulative loss budget. Name the field
            // so the two surfaces cannot be mistaken for one boolean.
            .fresh_loss_observed = dropped > last_dropped,
        };
        last_dropped = dropped;
        if (runtime_sm.g_runtime.reconcileLifecycle(std.time.milliTimestamp(), facts)) |next| {
            diag.info("lifecycle reconciled to {s}", .{next.toString()});
        }
    }
}

pub fn runDaemon() !void {
    runtime_identity.initialize();
    // POLICY-MUTATE-001: release any live/retired evidence-verdict set only
    // after this function's worker-join defers have run (LIFO: this defer is
    // registered first, so it executes last). Nothing is published at startup
    // — the pipeline falls back to the stack PolicySet until the first honest
    // policy.reload swap.
    defer state.freeRetiredPolicySets();
    // Install the sink before any startup work so failures before the control
    // pipe exists are still visible to the console/service harness.
    diag.Logger.setSink(diag.StderrSink.init());
    diag.Logger.setLevel(.info);
    // RB013-LOG: tee the diagnostic stream into a persisted file so
    // service-mode confirmation lines survive after exit. Console harnesses
    // keep their stderr capture; if the file cannot be opened the stream
    // falls back to stderr only.
    _ = installDiagnosticFileSink(std.heap.page_allocator, null);
    diag.info("AEGIS NIDS v5.0+ starting up", .{});

    // Startup diagnostics are intentionally limited to resolved paths and
    // component state; never print secrets or policy contents.  These values
    // are essential when a Windows service and a console launch have
    // different working directories.
    if (std.fs.cwd().realpathAlloc(std.heap.page_allocator, ".")) |cwd| {
        defer std.heap.page_allocator.free(cwd);
        diag.info("startup context: cwd={s}", .{cwd});
    } else |err| {
        diag.warn("startup context: unable to resolve cwd: {}", .{err});
    }

    // P1: Initialize runtime state machine
    runtime_sm.g_runtime.transition(.starting);
    state.initLossBudgetFromEnv();
    diag.info("loss budget: {d} rows per counter (AEGIS_LOSS_BUDGET; 0 = strict)", .{
        state.g_loss_budget.load(.acquire),
    });
    // BOOT-ID-001: counters are per-boot and in-memory. Stamp the epoch
    // before any surface can be read so every health/metrics row names it.
    state.initBootIdentity();
    diag.info("boot identity: id=0x{x} started_ms={d}", .{
        state.bootId(),
        state.bootStartedMs(),
    });
    runtime_sm.g_runtime.registerSubsystem(.zig, "zig", build_options.product_version, "core,detection,correlation");
    runtime_sm.g_runtime.registerSubsystem(.go, "go", build_options.product_version, "capture,nose");
    runtime_sm.g_runtime.registerSubsystem(.cpp, "cpp", "1.0.0", "etw,fim,registry,wfp");
    runtime_sm.g_runtime.registerSubsystem(.rust_pep, "rust_pep", "1.0.0", "enforcement,crypto");
    runtime_sm.g_runtime.registerSubsystem(.tier3, "tier3", "1.0.0", "authorization,pep");
    runtime_sm.g_runtime.registerSubsystem(.control, "control", "1.0.0", "pipe,audit");
    runtime_sm.g_runtime.registerSubsystem(.forensic, "forensic", "1.0.0", "ring,hash,replay");
    runtime_sm.g_runtime.subsystemStarted(.zig, @as(u32, @intCast(GetCurrentProcessId())));

    // 1. Run security self-check
    const sc = sec_check.SecurityCheck.run();
    sc.report();
    if (!sc.passed) {
        diag.err("security self-check failed; refusing to start in production mode", .{});
        return error.SecurityCheckFailed;
    }
    // The daemon is the authenticated runtime caller for pipeline-originated
    // enforcement requests. Keep a real PID and grant only the explicit
    // block capability; never fabricate 0xFFFFFFFF caller capabilities.
    state.g_runtime_pid = @as(u32, @intCast(GetCurrentProcessId()));
    state.g_runtime_capability_mask = 0x01;

    // 3. Probe capabilities
    const caps = manifest.probeCapabilities();
    manifest.RuntimeManifest.publish(caps);
    diag.info("Capabilities: npcap={} etw={} fim={} wfp={}", .{
        caps.has_npcap, caps.has_etw_realtime, caps.has_fim, caps.has_wfp_block,
    });

    // 4. Initialize core subsystems
    var arena = try mem.ByteArena.init(std.heap.page_allocator, 16 * 1024 * 1024);
    defer arena.deinit(std.heap.page_allocator);
    var forensic_ring = try forensic.ForensicRing.initMemory(std.heap.page_allocator, 64 * 1024 * 1024);
    defer forensic_ring.deinit(std.heap.page_allocator);
    state.g_forensic_ring = &forensic_ring;
    defer state.g_forensic_ring = null;
    state.g_wd = watchdog.ReliabilityWatchdog.init(std.heap.page_allocator); // PATCH-29: global watchdog
    defer state.g_wd.deinit();
    state.g_perf = .{}; // PATCH-31: global performance tracker
    // OBSERVABILITY-001: pin the process generation once, before any capture
    // thread or control query runs. Exposed on health.data_integrity so a soak
    // can prove a counter delta belongs to the same process generation.
    state.g_process_generation_ms.store(@intCast(@max(0, std.time.milliTimestamp())), .release);

    // 4a. SIEM forwarder (opt-in, default off). Enabled only with
    // AEGIS_SIEM=1; transport/format/endpoint/destination come from env
    // with fail-safe file defaults. The pipeline thread owns all
    // forward/flush calls; shutdown drains after the pipeline joins.
    initSiemFromEnv();

    // 4a2. Evidence-log projection (default ON, BE-EVI-097). Appends one
    // NDJSON line per detection to logs/aegis_core.ndjson — the file the
    // whole frontend fleet (CLI/desktop/web/mouth/aggregator/logs.tail)
    // tails. AEGIS_EVIDENCE_LOG=0 opts out. Init failure degrades to
    // no-op (drop-on-error); the forensic ring stays the record.
    {
        const forensic_log = @import("forensic/forensic_log.zig");
        var enabled = true;
        if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_EVIDENCE_LOG") catch null) |v| {
            defer std.heap.page_allocator.free(v);
            if (std.ascii.eqlIgnoreCase(v, "0") or std.ascii.eqlIgnoreCase(v, "false") or std.ascii.eqlIgnoreCase(v, "off")) {
                enabled = false;
            }
        }
        state.g_evidence_log_enabled = enabled;
        if (enabled) {
            forensic_log.init();
            diag.info("[EVIDENCE] NDJSON projection enabled (logs/aegis_core.ndjson)", .{});
        } else {
            diag.info("[EVIDENCE] NDJSON projection disabled by env", .{});
        }
    }
    defer @import("forensic/forensic_log.zig").shutdown();

    // 4a3. ALERT-FILE-001: local file-only alerts (always on, fixed path).
    // No env, no endpoint, no transport — one append line per detection to
    // logs/alerts.ndjson. The fixed path means no config can turn this into
    // an egress path; the loopback dashboard tails it read-only.
    {
        const alert_log = @import("forensic/alert_log.zig");
        alert_log.init();
        diag.info("[ALERT] local NDJSON alerts enabled ({s})", .{alert_log.ALERT_PATH});
    }

    // 4b. Tier-2 brain inspection loop (opt-in, default off). AEGIS_BRAIN=1
    // lets the pipeline offer detections to the brain over UDP for deep
    // inspection; findings return via the opt-in sensor pipe (T2-BRAIN-023).
    // Advisory only: the brain path never blocks, enforces, or gates detection.
    if (std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_BRAIN") catch null) |b| {
        defer std.heap.page_allocator.free(b);
        if (std.ascii.eqlIgnoreCase(b, "1") or std.ascii.eqlIgnoreCase(b, "true") or std.ascii.eqlIgnoreCase(b, "on")) {
            state.g_brain_enabled.store(true, .release);
            diag.info("[BRAIN] Tier-2 inspection enabled (daemon -> UDP 127.0.0.1:9999)", .{});
        }
    }

    // 5. Start fault injector (disabled by default)
    state.g_fi = fault.FaultInjector.fromEnv(); // PATCH-30: global fault injector

    // 6. Initialize detection engine
    var ac = sig.AhoCorasick.init(std.heap.page_allocator, 100_000) catch |err| {
        diag.err("failed to init Aho-Corasick: {}", .{err});
        return err;
    };
    defer ac.deinit();

    const runtime_root = runtime_paths.resolveRoot(std.heap.page_allocator) catch |err| {
        diag.err("cannot resolve AEGIS runtime root: {}", .{err});
        return err;
    };
    defer std.heap.page_allocator.free(runtime_root);
    diag.info("runtime bundle root: {s}", .{runtime_root});

    // FORENSIC-HMAC-001: optional keyed evidence chain. If configs/
    // forensic_chain.key exists (64 hex chars = 32-byte key), every forensic
    // record hash becomes HMAC-SHA256(key, ·) — a whole-chain rewrite then
    // requires the key. Missing file = legacy unkeyed chain (documented,
    // verified identically). The key is locked once the first record lands.
    chain_key_blk: {
        const key_path = runtime_paths.configPath(std.heap.page_allocator, runtime_root, "forensic_chain.key") catch break :chain_key_blk;
        defer std.heap.page_allocator.free(key_path);
        const key_file = std.fs.openFileAbsolute(key_path, .{}) catch break :chain_key_blk;
        defer key_file.close();
        const key_bytes = key_file.readToEndAlloc(std.heap.page_allocator, 256) catch break :chain_key_blk;
        defer std.heap.page_allocator.free(key_bytes);
        const trimmed = std.mem.trim(u8, key_bytes, " \r\n\t");
        var key: [forensic.HASH_BYTES]u8 = undefined;
        if (trimmed.len != 2 * forensic.HASH_BYTES) {
            diag.warn("forensic_chain.key: expected 64 hex chars, got {d} — legacy unkeyed chain", .{trimmed.len});
            break :chain_key_blk;
        }
        _ = std.fmt.hexToBytes(&key, trimmed) catch {
            diag.warn("forensic_chain.key: invalid hex — legacy unkeyed chain", .{});
            break :chain_key_blk;
        };
        state.g_forensic_ring.?.setChainKey(key) catch |err| {
            diag.warn("forensic_chain.key: cannot install: {} — legacy unkeyed chain", .{err});
            break :chain_key_blk;
        };
        diag.info("forensic chain: KEYED (HMAC-SHA256) — tamper-evidence upgraded", .{});
    }

    // 6a. Load Rules.json into Aho-Corasick
    var rules_loaded: u32 = 0;
    blk: {
        const rules_path = runtime_paths.configPath(std.heap.page_allocator, runtime_root, "Rules.json") catch |err| {
            diag.warn("config resolution: cannot build Rules.json path: {}", .{err});
            break :blk;
        };
        defer std.heap.page_allocator.free(rules_path);
        const rules_file = std.fs.openFileAbsolute(rules_path, .{}) catch |err| {
            diag.warn("config resolution: cannot open {s}: {} — detection engine has 0 rules", .{ rules_path, err });
            break :blk;
        };
        defer rules_file.close();
        const rules_bytes = rules_file.readToEndAlloc(std.heap.page_allocator, 4 * 1024 * 1024) catch |err| {
            diag.warn("cannot read {s}: {}", .{ rules_path, err });
            break :blk;
        };
        defer std.heap.page_allocator.free(rules_bytes);

        const rep = rule_loader.loadRulesInto(&ac, rules_bytes, rules_path);
        rules_loaded = rep.loaded;
        state.g_rules_loaded.store(rules_loaded, .monotonic);
        state.g_active_ac = &ac; // PATCH-14: expose AC for reload mechanism
        diag.info("loaded {} rules from {s}", .{ rules_loaded, rules_path });
        // RULE-LAYER-SCOPE-001: the startup load above builds ONE automaton, and
        // the pipeline falls back to it when the layered set is absent -- which is
        // exactly how kernel rules kept firing on network bytes on this host after
        // the split landed. Run the layered reload here too so startup and reload
        // leave the process in the same state.
        const layered = rule_loader.reloadRules();
        diag.info("layered rules at startup: loaded {} (network={} kernel_file={} kernel_process={} l2_pipe={})", .{
            layered.loaded,
            state.g_layer_rule_count[0],
            state.g_layer_rule_count[1],
            state.g_layer_rule_count[2],
            state.g_layer_rule_count[3],
        });
        // BE-DRIFT-098: name skipped rules at startup (not just counts)
        // so a patternless/disabled rule is visible before attack tests.
        var si: usize = 0;
        while (si < rep.skipped_id_count) : (si += 1) {
            diag.warn("startup: rule {s} not loaded (see reload report reasons)", .{rep.skippedId(si)});
        }
        if (rep.skipped_truncated) {
            diag.warn("startup: skipped-ID list truncated at {} entries", .{rule_loader.MAX_SKIPPED_IDS});
        }
    }
    if (rules_loaded == 0) {
        // A zero-rule runtime is not a valid NIDS configuration. Continuing
        // would make health appear usable while silently disabling the primary
        // detection path. Fail closed so a bad working directory, missing
        // config, or malformed Rules.json is immediately observable.
        diag.err("detection engine has 0 rules — refusing to start", .{});
        return error.RulesUnavailable;
    }

    // 6b. Load policy rules from configs/policies.json
    var ps = policy.PolicySet.init(std.heap.page_allocator);
    defer ps.deinit();
    // POLICY-EVAL-FULL: the parsed policy document must outlive the
    // PolicySet because predicate value_str slices point into it.
    var policy_doc: ?std.json.Parsed(std.json.Value) = null;
    defer if (policy_doc) |d| d.deinit();
    var policies_loaded: u32 = 0;
    policy_load_blk: {
        const pol_path = runtime_paths.configPath(std.heap.page_allocator, runtime_root, "policies.json") catch |err| {
            diag.warn("config resolution: cannot build policies.json path: {}", .{err});
            break :policy_load_blk;
        };
        defer std.heap.page_allocator.free(pol_path);
        const pol_file = std.fs.openFileAbsolute(pol_path, .{}) catch |err| {
            diag.warn("config resolution: cannot open {s}: {} — policy set empty", .{ pol_path, err });
            break :policy_load_blk;
        };
        defer pol_file.close();
        const pol_bytes = pol_file.readToEndAlloc(std.heap.page_allocator, 1 * 1024 * 1024) catch |err| {
            diag.warn("cannot read {s}: {}", .{ pol_path, err });
            break :policy_load_blk;
        };
        defer std.heap.page_allocator.free(pol_bytes);

        const pol_load = policy.loadPolicySetFromJson(std.heap.page_allocator, pol_bytes);
        if (pol_load.doc) |doc| policy_doc = doc;
        ps = pol_load.ps;
        policies_loaded = pol_load.report.loaded;
        if (pol_load.report.first_reject_reason) |reason| {
            diag.warn("{s}: policy load: {d} loaded, {d} rejected (first: id={d} reason={s})", .{ pol_path, pol_load.report.loaded, pol_load.report.rejected, pol_load.report.first_reject_id, reason });
        }

        // POL-PRIO-070: order by priority (stable — files without
        // priorities keep file order exactly).
        ps.sortByPriority();
        // TRUST-WIRE-082: opt-in signed-policy trust (ADR-0005
        // implementation). AEGIS_POLICY_ENFORCE_TRUSTED=1 plus a valid
        // sidecar (configs/policies.sig.json) over the exact bytes above
        // plus trust anchors (policy_trust.json file wins, else
        // AEGIS_POLICY_PUBKEY env) marks every loaded policy trusted.
        // Default (flag absent/off, or anything unverifiable): zero
        // behavior change — privileged actions keep escalating exactly
        // as before. Unsigned deployments are unaffected by construction.
        // BE-RCPT-091: anchor resolution + verification is the canonical
        // policy_signing.verifyEnvelope routine (shared with the
        // policy.verify control handler) — same verdicts, one code path.
        trust_blk: {
            const flag = std.process.getEnvVarOwned(std.heap.page_allocator, "AEGIS_POLICY_ENFORCE_TRUSTED") catch break :trust_blk;
            defer std.heap.page_allocator.free(flag);
            if (!policy_signing.trustOptIn(flag)) break :trust_blk;
            const rep = policy_signing.verifyEnvelope(std.heap.page_allocator, runtime_root, "policies.json", "policies.sig.json");
            if (!rep.doc_present) break :trust_blk;
            if (!rep.sidecar_present) {
                diag.warn("signed enforcement requested but policies.sig.json is absent; policies stay untrusted", .{});
                break :trust_blk;
            }
            if (rep.valid) {
                for (ps.policies.items) |*p| p.trusted = true;
                diag.info("signed enforcement: {} policies marked trusted (envelope VALID)", .{ps.policies.items.len});
            } else {
                diag.warn("signed enforcement requested but envelope {s} (anchors={s}); policies stay untrusted", .{ rep.reason.toString(), rep.anchor_source.toString() });
            }
        }
        state.g_policies_loaded.store(policies_loaded, .monotonic);
        diag.info("loaded {} policies from {s}", .{ policies_loaded, pol_path });
    }

    // 6c. Load TS-authored policy IR (verify-only mirror, T3-TSIR-025).
    // Absence is normal (advisory plane may not be compiled yet); an
    // invalid document warns and continues. This NEVER replaces the
    // runtime PolicySet above and NEVER touches enforcement authority.
    policy_ir_blk: {
        const ir_path = runtime_paths.configPath(std.heap.page_allocator, runtime_root, "policy_ir.json") catch |err| {
            diag.warn("config resolution: cannot build policy_ir.json path: {}", .{err});
            break :policy_ir_blk;
        };
        defer std.heap.page_allocator.free(ir_path);
        const ir_file = std.fs.openFileAbsolute(ir_path, .{}) catch {
            diag.info("no TS policy IR at {s}; continuing with runtime PolicySet only", .{ir_path});
            break :policy_ir_blk;
        };
        defer ir_file.close();
        const ir_bytes = ir_file.readToEndAlloc(std.heap.page_allocator, 1 * 1024 * 1024) catch |err| {
            diag.warn("cannot read {s}: {}", .{ ir_path, err });
            break :policy_ir_blk;
        };
        defer std.heap.page_allocator.free(ir_bytes);
        var loaded = policy_plane.loadIrFromJson(std.heap.page_allocator, ir_bytes) catch |err| {
            diag.warn("TS policy IR at {s} failed verification: {}; continuing with runtime PolicySet only", .{ ir_path, err });
            break :policy_ir_blk;
        };
        state.g_policy_ir = loaded;
        diag.info("TS policy IR verified: {} rules hash={s} compiler={s}", .{
            loaded.ir.rule_count,
            loaded.hash_hex[0..16],
            loaded.ir.compiler_version,
        });
        // POL-SIGN-079B: observe-only Ed25519 check. If the operator
        // placed a sidecar (policy_ir.sig.json) AND pinned a trust
        // anchor (AEGIS_POLICY_PUBKEY, 64 hex chars), verify the exact
        // bytes just loaded and expose the answer in metricsSnapshot.
        // Every other case stays unverified:false. This NEVER marks
        // anything trusted and NEVER touches enforcement authority.
        // CUSTODY-081: a reviewed trust file (configs/policy_trust.json,
        // gitignored live file, example tracks the shape) wins over the
        // env anchor when present; rotation works by listing old+new
        // key_ids side by side.
        // BE-RCPT-091: same canonical verifyEnvelope routine as the
        // policies envelope above and the policy.verify handler.
        state.g_policy_ir_verified.store(false, .monotonic);
        sig_blk: {
            const rep = policy_signing.verifyEnvelope(std.heap.page_allocator, runtime_root, "policy_ir.json", "policy_ir.sig.json");
            if (!rep.doc_present) break :sig_blk;
            // Present-but-broken file fails the check loudly (warn +
            // unverified) instead of silently falling back to env: a
            // reviewed file that no longer parses is operator error,
            // not an absent file.
            if (rep.anchors_broken) {
                diag.warn("policy_trust.json present but unusable; mirror stays unverified", .{});
            }
            state.g_policy_ir_verified.store(rep.valid, .monotonic);
            diag.info("TS policy IR signature: {s}", .{if (rep.valid) "VALID (observe-only, enforcement unchanged)" else "INVALID or untrusted anchor (mirror stays unverified)"});
        }
    }

    var ad = anom.AnomalyDetector.init(std.heap.page_allocator);
    defer ad.deinit();

    var ft = flow.FlowTable{};

    var tt = tracker.ThreatTracker.init(std.heap.page_allocator);
    defer tt.deinit();
    // EVT-210: publish the live tracker for the control plane before any
    // worker spawns. The incidents handler reads a bounded, mutex-copied
    // snapshot through this pointer; nothing else dereferences it.
    tracker.g_live = &tt;

    // XDR-WIRE-001: publish the advisory evidence fabric before any worker
    // spawns (same pattern as tracker.g_live). Advisory only: xdr.list is
    // the sole consumer; DEFCON, threat scoring, policy, PEP and
    // ActionDispatcher never read the fabric.
    xdr_runtime.startLive();

    // Tier-1 correlation stage (FLOW_MAP DATA-001 step 6). Static rule set:
    // IDs live in the 9000 block, outside the FNV-1a signature space, so a
    // correlation hit can never be mistaken for a signature rule match.
    // Observe-only: hits count as detections and escalate severity; the PEP
    // gate still owns every host effect.
    const corr_repeat_specs = [_]corr_mod.EventSpec{
        .{ .kind = .signature_match, .count = 5 },
    };
    const corr_brute_specs = [_]corr_mod.EventSpec{
        .{ .kind = .http_request, .count = 3 },
    };
    var corr_rules = [_]corr_mod.CorrelationRule{
        .{ .id = 9001, .events = &corr_repeat_specs, .window_sec = 60, .severity = .alert },
        .{ .id = 9002, .events = &corr_brute_specs, .window_sec = 30, .severity = .alert },
        corr_mod.Correlator.dnsExfilRule(),
    };
    var corr = corr_mod.Correlator.init(std.heap.page_allocator, &corr_rules);
    defer corr.deinit();

    // 7. Initialize PEP (PolicySet already loaded with policies from JSON)
    var pep_enf = pep.PepEnforcer.init();
    defer pep_enf.deinit();
    // P0.2: Tier-3 state machine initialization
    const tier3 = @import("policy/tier3_state.zig");
    tier3.g_tier3.beginInit();
    if (pep_enf.available) {
        tier3.g_tier3.markReady();
        diag.info("Tier-3 state: READY (PEP available)", .{});
    } else {
        tier3.g_tier3.markAbsent("aegis_pep.dll not loaded");
        diag.critical("Tier-3 state: ABSENT — PEP unavailable, DETECTION-ONLY MODE: no enforcement", .{});
    }
    // SHIELD-WIRE-123: optional support provider load/probe only. No
    // production flow consumes its verdict yet; keep payload_screening=false
    // even when the DLL loads. This does not affect PEP/enforcement state.
    const shield_screen = @import("policy/shield_screen.zig");
    if (shield_screen.tryLoadDefault()) {
        tier3.g_tier3.shield_loaded = true;
        diag.info("Optional Shield provider loaded (screening result not consumed by production flow)", .{});
    }
    // PATCH-15: PEP availability check — detection-only mode if unavailable
    state.g_pep_available.store(pep_enf.available, .monotonic);
    if (!pep_enf.available) {
        diag.critical("PEP unavailable (aegis_pep.dll not loaded) — DETECTION-ONLY MODE: no enforcement", .{});
    } else {
        diag.info("PEP available — prevention gate closed, DETECTION-ONLY MODE: provider ready, no host effect without receipt", .{});
    }
    // SLICE-C-LAB: lab-only prevention gate (G1). Compiled in only with
    // -Dlab-prevention-gate=true; default/production builds contain no
    // reachable caller, so the gate cannot open. In-memory only: a restart
    // re-closes it. Preconditions fail closed (docs/SLICE_C_LAB_GATE_DESIGN.md).
    if (build_options.lab_prevention_gate) {
        const gate_outcome = state.openPreventionGateLab(
            pep_enf.available,
            pep_enf.providerReady(),
            tier3.g_tier3.state == .ready,
            state.g_forensic_ring != null,
        );
        if (gate_outcome.opened) {
            diag.critical("LAB: prevention gate OPEN ({s}) — host mutation enabled for lab qualification ONLY", .{gate_outcome.reason});
            if (state.g_evidence_log_enabled) {
                @import("forensic/forensic_log.zig").log(.{
                    .level = .critical,
                    .event = "lab_prevention_gate_open",
                    .extra = "SLICE-C-LAB; in-memory only; restart re-closes; lab qualification builds only",
                });
            }
        } else {
            diag.warn("LAB: prevention gate stays closed ({s})", .{gate_outcome.reason});
        }
    }
    dispatcher.ActionDispatcher.init();
    defer dispatcher.ActionDispatcher.deinit();

    // PATCH-29: Register all threads in watchdog
    _ = state.g_wd.registerThread(watchdog.ThreadKind.pipeline, "pipeline");
    _ = state.g_wd.registerThread(watchdog.ThreadKind.capture, "capture");
    _ = state.g_wd.registerThread(watchdog.ThreadKind.host_telemetry, "etw");
    _ = state.g_wd.registerThread(watchdog.ThreadKind.host_telemetry, "fim");
    _ = state.g_wd.registerThread(watchdog.ThreadKind.host_telemetry, "registry");
    // 8. Federation/XDR (opt-in, default off). AEGIS_CLUSTER=1 enables
    // the cluster uplink: static peers from configs/cluster.json, TLS
    // material from env PEM paths (fail-closed), outbound-only publish
    // of detection reports. No listener, no policy authority — reports
    // only, enforcement stays local (ADR-0007 P4).
    federation_uplink.initFromEnv(std.heap.page_allocator) catch |err| {
        diag.warn("[CLUSTER] uplink init failed: {s}", .{@errorName(err)});
    };
    defer federation_uplink.shutdown();

    // PATCH-20: Initialize Windows Data Plane adapters (Phase 3)
    // These adapters feed real Windows telemetry into the pipeline.
    var etw_source = @import("windows/etw_realtime.zig").EtwSource.init();
    var fim_watcher = @import("windows/fim.zig").FimWatcher.init(std.heap.page_allocator);
    defer fim_watcher.deinit();
    var reg_monitor = @import("windows/registry_monitor.zig").RegistryMonitor.init(std.heap.page_allocator);
    defer reg_monitor.deinit();

    diag.info("AEGIS NIDS initialization complete — entering main loop", .{}); // 9. Main loop: pipeline processing + control pipe
    // PHASE-1: do not mark every subsystem RUNNING before its worker and
    // dependency have actually started. The supervisor below owns readiness.
    const start_ns = std.time.nanoTimestamp();
    if (builtin.os.tag == .windows) {
        // REBUILD-003: Initialize all bridges (WFP IOCTL, C++ IPC DLL, Rust Shield
        // DLL, UDP Brain). Bridges that fail to load degrade gracefully — same
        // contract as the legacy nids_main.zig startup path.
        // GAP-020: single-owner preflight FIRST -- before any worker (the
        // sensor pipe is unlimited-instance, so a stray second daemon would
        // split nose flow). Exit 3 = owned by another runtime, fail fast.
        if (control.controlPipeOwnedByAnother()) {
            diag.critical("control pipe already owned by another runtime -- refusing second instance (exit 3)", .{});
            std.process.exit(3);
        }
        bridge_init.initAll();
        defer bridge_init.shutdownAll();

        var supervisor = RuntimeSupervisor{};
        defer supervisor.shutdown();

        // Reset handshake state before creating workers. A readiness flag is
        // meaningful only for the current daemon generation.
        state.g_pipeline_ready.store(false, .release);
        state.g_sensor_ready.store(false, .release);
        state.g_nose_ready.store(false, .release);
        state.g_etw_ready.store(false, .release);
        state.g_fim_ready.store(false, .release);
        state.g_registry_ready.store(false, .release);
        state.g_worker_failed.store(false, .release);
        state.g_worker_failure_kind.store(@intFromEnum(state.WorkerFailureKind.none), .release);
        state.g_worker_failure_mask.store(0, .release);

        // VISIBILITY-001: publish the operator-selected ingress mode BEFORE
        // any capture thread spawns. The Nose reader starts before the WFP
        // telemetry loop; without this the first frames could be admitted
        // under both sources. Enforcement stays fail-open until the kernel
        // provider actually reports `ok` (see noseFrameIsShadowed).
        source_arbiter.publishStartupMode(wfp_telemetry.capturePrimaryKernelOptIn());

        // REBUILD-003: Named-pipe sensor thread (\\.\pipe\aegis_sensor_pipe_t1).
        // Exits when bridge_init.requestShutdown() is signalled.
        supervisor.sensor = std.Thread.spawn(.{}, legacy_capture.capture_packets, .{ std.heap.page_allocator, "" }) catch |err| blk: {
            diag.warn("failed to spawn pipe sensor thread: {} — sensor disabled", .{err});
            state.markWorkerFailure(.sensor);
            break :blk null;
        };

        // Start pipeline loop in a separate thread
        supervisor.pipeline = std.Thread.spawn(.{}, processor.pipelineLoop, .{
            &ac, &ad, &ft, &corr, &tt, &ps, &pep_enf, &forensic_ring, rules_loaded, 0,
        }) catch |err| {
            diag.err("failed to spawn pipeline thread: {} — RECOVERY: system runs in degraded mode", .{err});
            state.markWorkerFailure(.pipeline);
            return err;
        };

        // Canonical network ingress is Go Nose -> aegis_nose -> Zig reader.
        // Do not start the legacy direct Zig Npcap path in production: running
        // both paths creates duplicate events and independent event-id streams,
        // making exactly-once forensic identity impossible. The direct adapter
        // remains available to focused diagnostics/tests, but is not a runtime
        // acquisition authority.
        //
        // EVT-200: single exception -- AEGIS_DAEMON_IFACE set. A pinned lab
        // interface (e.g. host-only VMnet) carries DISJOINT traffic from the
        // nose path, so no duplicates arise, and nose-pipe frames are
        // metadata-only (lengths+hashes, no payload bytes) while direct
        // capture pushes full packets -- L7 Tier-1 can only match here.
        // AEGIS_NOSE_IFACE must also name the exact selector passed to the Go
        // Nose --iface process. Missing or spelling-overlapping selectors fail
        // closed here; the adapter then resolves both against pcap_findalldevs
        // and refuses when they name the same adapter (AEGIS_NOSE_IFACE may be
        // a GUID while the lab pin is a description, and a duplicate ingress
        // stream is not a second detection).
        // Unset keeps the historical disabled behavior byte-identically.
        // A set-but-unmatched value fails closed inside NpcapAdapter.open.
        const lab_iface = std.process.getEnvVarOwned(std.heap.page_allocator, npcap.DAEMON_IFACE_ENV) catch null;
        const nose_iface = std.process.getEnvVarOwned(std.heap.page_allocator, npcap.NOSE_IFACE_ENV) catch null;
        defer if (nose_iface) |value| std.heap.page_allocator.free(value);
        if (lab_iface) |filter| {
            defer std.heap.page_allocator.free(filter);
            if (filter.len > 0) {
                if (nose_iface == null or nose_iface.?.len == 0) {
                    diag.err("{s} is set but {s} is missing -- refusing direct Npcap because Go Nose interface is unknown", .{ npcap.DAEMON_IFACE_ENV, npcap.NOSE_IFACE_ENV });
                } else if (!directNpcapSelectorsAllowed(filter, nose_iface)) {
                    diag.err("direct Npcap selector {s} shares a spelling with Go Nose selector {s} -- direct capture disabled (device identity is re-checked in the adapter)", .{ filter, nose_iface.? });
                } else {
                    supervisor.direct_capture = std.Thread.spawn(.{}, packet_callback.captureThread, .{}) catch |err| blk: {
                        diag.warn("failed to spawn direct capture thread: {} -- lab capture disabled", .{err});
                        state.markWorkerFailure(.sensor);
                        break :blk null;
                    };
                    if (supervisor.direct_capture != null) diag.info("direct Zig Npcap capture STARTED (lab={s}, nose={s}, selectors proven disjoint)", .{ filter, nose_iface.? });
                }
            } else {
                diag.info("direct Zig Npcap capture disabled; Go Nose is canonical network ingress", .{});
            }
        } else {
            diag.info("direct Zig Npcap capture disabled; Go Nose is canonical network ingress", .{});
        }

        // Canonical Go Nose -> named pipe -> detector pipeline queue path.
        supervisor.nose_reader = std.Thread.spawn(.{}, nose_reader.runPipeReaderLoop, .{&state.g_stop_requested}) catch |err| blk: {
            diag.warn("failed to spawn Go Nose pipe reader: {} — external capture disabled", .{err});
            state.markWorkerFailure(.nose);
            break :blk null;
        };

        // SENSOR-SUPERVISE-001: the product must bring up its own sensor.
        // Before this, nothing in the installer or the boot task started
        // `aegis-nose.exe`; a reboot left the network plane dark while every
        // service still reported RUNNING. The supervisor spawns the sensor as
        // a child of this runtime, republishes its pid for health, and keeps
        // exactly one writer on the pipe.
        supervisor.nose_supervisor = std.Thread.spawn(.{}, nose_supervisor.runLoop, .{&state.g_stop_requested}) catch |err| blk: {
            diag.warn("failed to spawn Go Nose supervisor: {} — sensor must be started externally", .{err});
            state.markWorkerFailure(.nose);
            break :blk null;
        };

        // EVT-202: kernel WFP flow telemetry (submit-only). Always spawned:
        // driver-absent hosts idle in a quiet retry loop, and the Rust
        // adapter is the sole device owner (no handle taken here), so this
        // cannot race or blind anything. See wfp_telemetry.zig for the
        // never-inspect-never-block contract.
        // READY-PROMOTION-001: sample the lifecycle off the startup path.
        supervisor.lifecycle = std.Thread.spawn(.{}, lifecycleLoop, .{&state.g_stop_requested}) catch |err| blk: {
            diag.warn("failed to spawn lifecycle sampler: {} — lifecycle stays at its startup value", .{err});
            break :blk null;
        };

        supervisor.wfp_telemetry = std.Thread.spawn(.{}, wfp_telemetry.telemetryLoop, .{&state.g_stop_requested}) catch |err| blk: {
            diag.warn("failed to spawn WFP telemetry thread: {} — kernel flow telemetry disabled", .{err});
            break :blk null;
        };

        // EVT-230: kernel minifilter host telemetry (file-create + process
        // create/exit rows) via \AegisMinifilterPort. Always spawned:
        // driver-absent hosts stay in a labeled retry loop (queue.stats
        // `minifilter` block reports unavailable), never silent.
        // Observe-only: drained rows are detection input, never enforcement.
        supervisor.minifilter = std.Thread.spawn(.{}, minifilter_reader.minifilterReaderLoop, .{}) catch |err| blk: {
            diag.warn("failed to spawn minifilter reader: {} — kernel host telemetry disabled", .{err});
            break :blk null;
        };
        if (supervisor.minifilter != null) diag.info("minifilter kernel host telemetry reader started", .{});

        // Native named-pipe enumeration is part of the active daemon path.
        // It remains observe-only and publishes into the same pipeline queue.
        pipe_monitor.setEventPublisher(publishPipeObservation);
        supervisor.pipe_monitor = std.Thread.spawn(.{}, pipe_monitor.pipeMonitorLoop, .{}) catch |err| blk: {
            diag.warn("failed to spawn named-pipe monitor: {} — pipe telemetry disabled", .{err});
            break :blk null;
        };
        if (supervisor.pipe_monitor != null) diag.info("named-pipe monitor started", .{});

        // PATCH-20: Start Windows Data Plane adapter threads (Phase 3)
        // ETW thread: receives Windows kernel events (process, file, registry, image)
        supervisor.etw = std.Thread.spawn(.{}, telemetry.etwThread, .{&etw_source}) catch |err| blk: {
            diag.warn("failed to spawn ETW thread: {} — ETW disabled", .{err});
            state.markWorkerFailure(.etw);
            break :blk null;
        };
        // FIM thread: polls file integrity changes
        supervisor.fim = std.Thread.spawn(.{}, telemetry.fimThread, .{&fim_watcher}) catch |err| blk: {
            diag.warn("failed to spawn FIM thread: {} — FIM disabled", .{err});
            state.markWorkerFailure(.fim);
            break :blk null;
        };
        // Registry thread: polls registry changes
        supervisor.registry = std.Thread.spawn(.{}, telemetry.registryThread, .{&reg_monitor}) catch |err| blk: {
            diag.warn("failed to spawn registry thread: {} — registry monitoring disabled", .{err});
            state.markWorkerFailure(.registry);
            break :blk null;
        };

        // XDR-005-A: observe-only Windows TCP endpoint telemetry. Default-on
        // with the AEGIS_HOSTNET=0 kill switch. It is deliberately outside
        // the readiness barrier and the status subsystem list: this is an
        // advisory evidence source, and a table-query failure must not block
        // or degrade the rest of the daemon.
        const hostnet_cfg = host_net.initFromEnv();
        if (hostnet_cfg.enabled) {
            supervisor.hostnet = std.Thread.spawn(.{}, telemetry.hostNetThread, .{}) catch |err| blk: {
                diag.warn("failed to spawn host_net thread: {} — host socket telemetry disabled", .{err});
                break :blk null;
            };
            if (supervisor.hostnet != null) {
                diag.info("host_net observe-only TCP telemetry started interval_ms={d}", .{hostnet_cfg.poll_ms});
            }
        } else {
            diag.info("host_net disabled by AEGIS_HOSTNET kill switch", .{});
        }

        // Bounded readiness barrier: thread creation alone is not readiness.
        // The C++/Windows telemetry subsystem is represented by ETW, FIM, and
        // Registry readiness. Waiting only for pipeline_ready published the
        // subsystem as degraded before those adapters finished initializing,
        // and there was no later promotion to RUNNING. Wait for the complete
        // sensor set, but retain a hard timeout so a broken adapter cannot
        // block daemon startup indefinitely.
        var readiness_wait_ms: u32 = 0;
        while ((!state.g_pipeline_ready.load(.acquire) or
            !state.g_etw_ready.load(.acquire) or
            !state.g_fim_ready.load(.acquire) or
            !state.g_registry_ready.load(.acquire)) and
            !state.g_worker_failed.load(.acquire) and
            readiness_wait_ms < 5000)
        {
            std.time.sleep(10 * std.time.ns_per_ms);
            readiness_wait_ms += 10;
        }

        // Publish subsystem state from the same readiness facts used by the
        // supervisor. Do not leave registered subsystems at their default
        // STOPPED state after their workers have actually initialized.
        const runtime_pid = @as(u32, @intCast(GetCurrentProcessId()));
        if (state.g_nose_ready.load(.acquire)) {
            // CTRL-002: .go is an external process. Report its real pid when
            // the pipe handshake captured one; 0 means "not reported", never
            // the daemon's own pid (subsystemStarted accepts 0).
            runtime_sm.g_runtime.subsystemStarted(.go, state.g_nose_peer_pid.load(.acquire));
        } else {
            runtime_sm.g_runtime.subsystemDegraded(.go, "go_nose_not_ready");
        }
        if (state.g_etw_ready.load(.acquire) and state.g_fim_ready.load(.acquire) and state.g_registry_ready.load(.acquire)) {
            runtime_sm.g_runtime.subsystemStarted(.cpp, runtime_pid);
        } else {
            runtime_sm.g_runtime.subsystemDegraded(.cpp, "windows_telemetry_not_ready");
        }
        if (pep_enf.available) {
            runtime_sm.g_runtime.subsystemStarted(.rust_pep, runtime_pid);
        } else {
            runtime_sm.g_runtime.subsystemDegraded(.rust_pep, "pep_unavailable");
        }
        // Tier-3 authority is the PEP/payload-screening layer. WFP is the
        // separate host-effect provider and must not make Tier-3 appear
        // STOPPED when policy authority is ready but host enforcement is
        // unavailable. The health contract reports provider_ready and
        // host_effect_capable independently and keeps the overall gate
        // fail-closed until WFP is actually attested.
        if (pep_enf.available) {
            runtime_sm.g_runtime.subsystemStarted(.tier3, runtime_pid);
        } else {
            runtime_sm.g_runtime.subsystemDegraded(.tier3, "tier3_dependencies_not_ready");
        }
        runtime_sm.g_runtime.subsystemStarted(.control, runtime_pid);
        runtime_sm.g_runtime.subsystemStarted(.forensic, runtime_pid);

        // A runtime with a live pipeline but missing enforcement/bridge
        // dependencies must not be advertised as fully RUNNING. The control
        // pipe may remain available for diagnostics, but the state machine is
        // degraded until every required bridge is active.
        const pipeline_failed = (state.workerFailureMask() & 0x01) != 0;
        const bridges_ready = bridge_init.allActive();
        if (!bridges_ready) {
            diag.warn("runtime degraded: required bridge dependency is unavailable", .{});
        }
        if (state.g_pipeline_ready.load(.acquire) and !pipeline_failed and bridges_ready) {
            runtime_sm.g_runtime.transition(.running);
        } else {
            runtime_sm.g_runtime.transition(.degraded);
        }
        service.setServiceStatus(SERVICE_RUNNING, 0);

        // Serve control pipe under a bounded-stop supervisor
        // (PATCH-CONTROLPIPE-BOUNDED-STOP-001). GAP-020: a create failure
        // means no control plane (duplicate owner or broken endpoint) --
        // exit non-zero fast instead of running blind; the preflight above
        // catches the common case, this covers the race. The supervised
        // wrapper guarantees the STOP wait is bounded even when a stalled
        // client parks the server in synchronous pipe I/O.
        control.runControlServerSupervised(&caps, start_ns) catch |err| {
            diag.err("control server error: {}", .{err});
            if (err == error.ControlPipeCreateFailed) std.process.exit(1);
        };
        supervisor.requestStop();
    } else {
        // Non-Windows: run pipeline + control loop on main thread
        diag.info("running pipeline loop (non-Windows test mode)", .{});
        processor.pipelineLoop(&ac, &ad, &ft, &corr, &tt, &ps, &pep_enf, &forensic_ring, rules_loaded, 0);
    }

    diag.info("AEGIS NIDS shutting down", .{});
}

test "installDiagnosticFileSink persists diagnostic lines to a file" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(dir_path);
    const prev_sink = diag.Logger.getSink();
    // Never restore null: a null prev makes this restore a no-op and leaves
    // the logger pointing at this test's tee after its globals are torn down.
    defer diag.Logger.setSink(prev_sink orelse diag.StderrSink.init());
    // Close the module-level sink before tmp cleanup: the FileHandle inside
    // g_diag_file_sink must not outlive the directory it points into.
    defer {
        if (g_diag_file_sink) |*fs| fs.deinit();
        g_diag_file_sink = null;
        g_diag_tee = null;
    }
    try std.testing.expect(installDiagnosticFileSink(alloc, dir_path));
    diag.info("rb013 tee probe line", .{});
    const data = try tmp.dir.readFileAlloc(alloc, "aegis-daemon-diagnostic.log", 1 << 16);
    defer alloc.free(data);
    try std.testing.expect(std.mem.indexOf(u8, data, "rb013 tee probe line") != null);
    try std.testing.expect(std.mem.indexOf(u8, data, "[info]") != null);
}

test "installDiagnosticFileSink is fail-open on an impossible directory" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // A regular file where makePath needs a directory makes the path
    // impossible on every platform; the helper must report failure without
    // panicking and leave the logger usable.
    try tmp.dir.writeFile(.{ .sub_path = "blocker", .data = "" });
    const tmp_real = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(tmp_real);
    const blocked = try std.fs.path.join(alloc, &.{ tmp_real, "blocker", "sub" });
    defer alloc.free(blocked);
    const prev_sink = diag.Logger.getSink();
    defer diag.Logger.setSink(prev_sink orelse diag.StderrSink.init());
    try std.testing.expect(!installDiagnosticFileSink(alloc, blocked));
    diag.info("rb013 fallback probe", .{});
}
