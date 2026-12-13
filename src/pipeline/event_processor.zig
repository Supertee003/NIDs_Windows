//! Detection pipeline: event processing and the pipeline loop.
//!
//! Extracted from main.zig. processEvent() runs one queued event through
//! flow lookup, signature matching, anomaly detection, threat tracking,
//! policy evaluation, PEP enforcement, and forensic recording. pipelineLoop()
//! drains the queue until shutdown.

const std = @import("std");
const builtin = @import("builtin");
const event = @import("../contract/event.zig");
const diag = @import("../core/diagnostics.zig");
const flow = @import("../capture/flow_table.zig");
const l7_payload = @import("../capture/proto/l7_payload.zig");
const sig = @import("../detection/signature_engine.zig");
const proto_anomaly = @import("../detection/proto_anomaly.zig");
const l4 = @import("l4_matcher.zig");
const anom = @import("../detection/anomaly_detector.zig");
const corr_mod = @import("../detection/correlator.zig");
const tracker = @import("../detection/threat_tracker.zig");
const policy = @import("../policy/policy_ir.zig");
const pep = @import("../policy/pep_bindings.zig");
const forensic = @import("../forensic/forensic_pipeline.zig");
const forensic_log = @import("../forensic/forensic_log.zig");
const ids_receipt = @import("../forensic/ids_evidence_receipt.zig");
const trace_mod = @import("../forensic/decision_trace.zig");
const dispatcher = @import("../policy/action_dispatcher.zig");
const watchdog = @import("../reliability/watchdog.zig");
const hist = @import("../reliability/latency_histogram.zig");
const clock = @import("../reliability/monotonic_clock.zig");
const state = @import("runtime_state.zig");
const queue = @import("event_queue.zig");
const producer_identity = @import("../capture/producer_identity.zig");
const runtime_identity = @import("../core/runtime_identity.zig");
const siem_mod = @import("../forensic/siem_forwarder.zig");
const alert_log = @import("../forensic/alert_log.zig");
const brain_mod = @import("../core/bridge_init.zig");
const xdr_runtime = @import("../xdr/xdr_runtime.zig");
const xdr_evidence_flow = @import("../xdr/xdr_evidence_flow.zig");

/// Host telemetry is evidence/advisory input under ADR-0009. Keep the source
/// classification explicit so even a host event labeled `signature_match`
/// cannot enter threat scoring or policy/PEP through a shared code path.
fn isHostTelemetrySource(source: event.EventSource) bool {
    return switch (source) {
        .capture_etw, .capture_fim, .capture_registry, .capture_host_net => true,
        else => false,
    };
}

/// Correlation rules in the production pipeline consume network detections.
/// Host telemetry remains available to evidence/XDR, but must not contribute
/// to a network correlation window keyed only by source address.
fn shouldObserveCorrelation(source: event.EventSource) bool {
    return !isHostTelemetrySource(source);
}

/// Network flow tables are keyed by transport endpoints. Host telemetry has
/// no corresponding packet flow, so assigning these events would fabricate a
/// shared zero-tuple flow. Preserve their event/source identity in evidence;
/// only network/core sources receive a FlowRecord.
fn shouldAssignFlowId(source: event.EventSource) bool {
    return !isHostTelemetrySource(source);
}

/// XDR-WIRE-001 advisory entity key. Full v6 identity wins when the queue
/// sidecar carries it (never the documented prefix-as-address wart);
/// otherwise the v4 dotted source address; a zero address is refused.
fn xdrEntityKey(sidecar: ?[16]u8, v4: u32, buf: *[64]u8) []const u8 {
    if (sidecar) |full6| {
        const hex_chars = "0123456789abcdef";
        buf[0] = 'v';
        buf[1] = '6';
        buf[2] = ':';
        var i: usize = 0;
        while (i < 16) : (i += 1) {
            buf[3 + i * 2] = hex_chars[full6[i] >> 4];
            buf[4 + i * 2] = hex_chars[full6[i] & 0x0F];
        }
        return buf[0..35];
    }
    if (v4 == 0) return "";
    return std.fmt.bufPrint(buf, "v4:{d}.{d}.{d}.{d}", .{
        (v4 >> 24) & 0xFF,
        (v4 >> 16) & 0xFF,
        (v4 >> 8) & 0xFF,
        v4 & 0xFF,
    }) catch "";
}

/// XDR-005-A: the only host evidence the XDR fabric accepts without a
/// detection identity. Exact tuple, no wildcards: a host socket observation
/// is `capture_host_net` + `host_socket_observed` + `rule_id == 0` plus a
/// nonzero peer address. Anything else must follow the detection-identity
/// path or stay out of XDR entirely.
fn isXdrHostSocketObservation(ev: *const event.IpcEvent, src6: ?[16]u8) bool {
    return ev.source == .capture_host_net and
        ev.kind == .host_socket_observed and
        ev.rule_id == 0 and
        (ev.src_ip != 0 or src6 != null);
}

/// Return an upstream host-detector identity for forensic recording and an
/// IDS Evidence Receipt only. Network capture keeps its existing paths.
fn hostDetectorRuleId(ev: *const event.IpcEvent) u32 {
    if (ev.rule_id == 0) return 0;
    return if (isHostTelemetrySource(ev.source)) ev.rule_id else 0;
}

/// GAP-015 p95: record one stage interval and return now for chaining.
/// Mutex-guarded like the whole-pipeline observe (same race, same fix);
/// saturating cast keeps a clock step harmless instead of trapping.
fn markStage(stage: hist.Stage, since_ns: i128) i128 {
    const now = clock.nowNs();
    const delta: u64 = @intCast(@max(0, now - since_ns));
    state.g_perf_mutex.lock();
    state.g_perf.observe(stage, delta);
    state.g_perf_mutex.unlock();
    return now;
}

/// Persist one queued event through the canonical forensic writer. The queue
/// rejects split IPv6 pairs, so a full pair is always recorded atomically.
fn appendForensicRecord(
    ring: *forensic.ForensicRing,
    qe: *const queue.QueuedEvent,
    ev: *const event.IpcEvent,
    audit_id: u64,
    policy_id: u32,
    pep_decision: u8,
    severity: u8,
) u64 {
    if (qe.src_ipv6) |src6| {
        if (qe.dst_ipv6) |dst6| {
            return ring.appendWithNetworkMetadata(
                ev,
                qe.payload[0..qe.payload_len],
                audit_id,
                policy_id,
                pep_decision,
                severity,
                qe.direction,
                src6,
                dst6,
            );
        }
    }
    if (qe.direction) |direction| {
        return ring.appendWithDirection(
            ev,
            qe.payload[0..qe.payload_len],
            audit_id,
            policy_id,
            pep_decision,
            severity,
            direction,
        );
    }
    return ring.append(ev, qe.payload[0..qe.payload_len], audit_id, policy_id, pep_decision, severity);
}

/// XDR-RECEIPT-002: persist one frozen advisory XDR assessment through the
/// recording-only evidence bridge. The bridge appends a versioned snapshot to
/// the hash-chained forensic ring and issues an IDS Evidence Receipt after
/// hash read-back. This helper has no policy/PEP/DEFCON input or output; a
/// failure is counted and dropped, never escalated.
fn recordXdrAdvisoryReceipt(
    ring: *forensic.ForensicRing,
    out: *const xdr_runtime.ObserveOutcome,
    source_event: *const event.IpcEvent,
) ?xdr_evidence_flow.RecordedAssessment {
    if (!out.frozen or out.row_count == 0 or out.row_count > out.rows.len) return null;
    if (source_event.event_id == 0 or source_event.timestamp_ns == 0) {
        xdr_runtime.noteReceiptSkipped();
        return null;
    }
    const assessed_at_ms = std.math.cast(i64, source_event.timestamp_ns / std.time.ns_per_ms) orelse {
        xdr_runtime.noteReceiptSkipped();
        return null;
    };
    const recorded = xdr_evidence_flow.recordAssessment(
        ring,
        source_event,
        out.rows[0..out.row_count],
        assessed_at_ms,
    ) catch {
        xdr_runtime.noteReceiptFailed();
        return null;
    };
    xdr_runtime.noteReceiptRecorded();
    return recorded;
}

/// Process a single event through the detection pipeline:
///   1. Flow table lookup/update
///   2. Aho-Corasick signature matching
///   3. Anomaly detection
///   4. Threat tracking
///   5. Forensic recording
/// RULE-LAYER-SCOPE-001: which rule layer an event source belongs to.
///
/// Returning null means "this source has no payload rules", not "use all of
/// them": an unknown producer must not inherit the network catalog by accident.
/// PROC-LAYER-001: a process event belongs to the process layer no matter which
/// sensor carried it. The rows that actually produce `etw_process_create` on
/// this host come from the minifilter (`file_sensor`), and selecting by source
/// alone sent them to the *file* automaton -- so R2001-R2005 could not fire even
/// though the event existed. Kind wins where the kind is process-scoped; every
/// other row keeps the source mapping unchanged.
fn ruleLayerIndexForSource(source: event.EventSource, kind: event.EventKind) ?usize {
    switch (kind) {
        .etw_process_create, .etw_process_exit => return @intFromEnum(state.RuleLayer.kernel_process),
        else => {},
    }
    return switch (source) {
        .capture_npcap, .capture_wfp => @intFromEnum(state.RuleLayer.network),
        .capture_fim, .capture_registry => @intFromEnum(state.RuleLayer.kernel_file),
        .capture_etw => @intFromEnum(state.RuleLayer.kernel_process),
        .capture_pipe_monitor => @intFromEnum(state.RuleLayer.l2_pipe),
        else => null,
    };
}

/// RULE-LAYER-FAILCLOSED-001: selection result for one event. `unavailable`
/// is true only for a configured layer whose automaton failed to build after
/// layered mode was activated -- not for an unowned source or an empty layer.
const RuleAutomatonSelection = struct {
    automaton: ?*sig.AhoCorasick,
    unavailable: bool,
};

/// Resolve the layer-local automaton under g_ac_mutex. Once a layered ruleset
/// has been installed, a missing AC for a configured layer must never fall
/// back to g_active_ac: that would run another layer's signatures on these
/// bytes. The legacy fallback is valid only before the first layered swap.
fn resolveRuleAutomaton(
    source: event.EventSource,
    kind: event.EventKind,
    layered_active: bool,
    legacy: ?*sig.AhoCorasick,
    layer_acs: [state.RULE_LAYER_COUNT]?*sig.AhoCorasick,
    layer_rule_counts: [state.RULE_LAYER_COUNT]u32,
    has_payload: bool,
    unavailable_counter: *std.atomic.Value(u64),
) RuleAutomatonSelection {
    const li = ruleLayerIndexForSource(source, kind) orelse return .{ .automaton = null, .unavailable = false };
    if (!layered_active) return .{ .automaton = legacy, .unavailable = false };
    if (layer_acs[li]) |ac| return .{ .automaton = ac, .unavailable = false };

    const unavailable = layer_rule_counts[li] > 0;
    if (unavailable and has_payload) _ = unavailable_counter.fetchAdd(1, .monotonic);
    return .{ .automaton = null, .unavailable = unavailable };
}

// P4-F6 (issue #44): these three detector calls can fail on allocation. The
// old `catch null` discarded the error and kept the event moving, which is the
// right liveness choice but left detection degradation invisible. Count each
// failure at its own site, warn, and keep the event flowing. These are NOT
// event-loss counters and must never feed `data_loss_observed`.
fn observeCorrelationCounted(corr: *corr_mod.Correlator, ev: *const event.IpcEvent) ?u32 {
    return corr.observe(ev) catch |err| {
        _ = state.g_correlator_observe_errors.fetchAdd(1, .monotonic);
        diag.warn("correlation observe failed (event continues): {}", .{err});
        return null;
    };
}

fn observeAnomalyCounted(ad: *anom.AnomalyDetector, key: anom.EntityKey, value: f64) ?f64 {
    return ad.observe(key, value) catch |err| {
        _ = state.g_anomaly_observe_errors.fetchAdd(1, .monotonic);
        diag.warn("anomaly observe failed (event continues): {}", .{err});
        return null;
    };
}

fn observeThreatCounted(tt: *tracker.ThreatTracker, ev: *const event.IpcEvent, weight: u16) ?*tracker.Incident {
    return tt.observeFlowThreat(ev, weight) catch |err| {
        _ = state.g_threat_tracker_observe_errors.fetchAdd(1, .monotonic);
        diag.warn("threat observe failed (event continues): {}", .{err});
        return null;
    };
}

fn processEvent(
    qe: *const queue.QueuedEvent,
    _: *sig.AhoCorasick, // using g_active_ac global instead
    ad: *anom.AnomalyDetector,
    ft: *flow.FlowTable,
    corr: *corr_mod.Correlator,
    tt: *tracker.ThreatTracker,
    ps: *policy.PolicySet,
    pep_enf: *pep.PepEnforcer,
    forensic_ring: *forensic.ForensicRing,
    _: u32, // using g_rules_loaded global instead
    _: hist.Stage, // performance tracking (reserved for future use)
) !void {
    // Queue entries are immutable from the consumer's perspective. Work on a
    // local mutable copy so detector results become part of the same event
    // object used by policy, PEP, audit, and forensic stages.
    var ev_copy = qe.ev;
    const ev = &ev_copy;
    _ = state.g_pipeline_events_processed.fetchAdd(1, .monotonic);
    // CTRL-002: per-source liveness stamp. healthJson projects these onto
    // subsystems so a live lane never reports `last_event_ms: 0`.
    state.noteSourceEvent(@intFromEnum(ev.source), std.time.milliTimestamp());
    // GAP-015 p95: per-stage latency marks (the whole-pipeline observe in
    // pipelineLoop cannot attribute the tail). Each mark is one uncontended
    // mutex hold; readers snapshot under the same mutex.
    var t_prev = clock.nowNs();
    // CTRL-002: real liveness timestamp for the health contract (§4.1).
    const now_ms = std.time.milliTimestamp();
    state.g_last_event_ms.store(now_ms, .monotonic);

    // Create security decision trace (128 bytes on stack)
    const trace_id = state.g_trace_id.fetchAdd(1, .monotonic) + 1;
    var decision_trace = trace_mod.SecurityDecisionTrace.init(trace_id, ev);

    // 1. Flow table: lookup or create flow for this event's 5-tuple.
    // V6-FLOW-036: v2 frames carry full addresses in the queue sidecars and
    // key the flow on all 16 bytes with is_ipv6=true. v1 frames (and every
    // other producer) have null sidecars: zero-padded u32 identity with
    // is_ipv6=false, exactly as before. Detection/policy/forensic identity
    // (u32 + bit2 guard) is untouched by this change.
    const is_ipv6 = qe.src_ipv6 != null and qe.dst_ipv6 != null;
    const src_ip_bytes: [16]u8 = qe.src_ipv6 orelse blk: {
        var ip: [16]u8 = [_]u8{0} ** 16;
        const src_bytes: [4]u8 = @bitCast(ev.src_ip);
        @memcpy(ip[0..4], &src_bytes);
        break :blk ip;
    };
    const dst_ip_bytes: [16]u8 = qe.dst_ipv6 orelse blk: {
        var ip: [16]u8 = [_]u8{0} ** 16;
        const dst_bytes: [4]u8 = @bitCast(ev.dst_ip);
        @memcpy(ip[0..4], &dst_bytes);
        break :blk ip;
    };
    const fkey = flow.FlowKey.normalize(src_ip_bytes, dst_ip_bytes, ev.src_port, ev.dst_port, ev.protocol, is_ipv6);
    // FLOW-ID-051: stamp the table's flow identity onto the event. The
    // lookup result used to be discarded, so every event kept flow_id=0
    // and the threat tracker scored the whole world on one shared Flow 0.
    // Host telemetry is an observation, not a network packet flow; it keeps
    // flow_id=0. Network and core producers retain the existing flow path.
    if (shouldAssignFlowId(ev.source)) assignFlowId(ft, ev, fkey);
    t_prev = markStage(.decode_to_flow, t_prev);

    // 2. Aho-Corasick signature matching (if rules are loaded)
    // Use mutex-protected global AC pointer for hot-reload support
    var matched_rule_id: u32 = 0;
    var protocol_anomaly_rule_id: u32 = 0;
    // PAYLOAD-ENVELOPE-V3-001 / ADR-0001: Zig is the sole detection-verdict
    // authority. Acquisition tiers (Go Nose, WFP, C++) report evidence only.
    // A signature_match/rule_id arriving from an upstream network producer is
    // never promoted to a detection here — detections come from the Zig
    // Aho-Corasick/L4/L7 stages below. Host detector identity stays on its
    // separate evidence-only channel (`hostDetectorRuleId`).
    var active_ac: ?*sig.AhoCorasick = null;
    var l4_rules: [l4.MAX_RULES]l4.Rule = l4.empty_rules;
    var l4_count: usize = 0;
    state.g_ac_mutex.lock();
    // RULE-LAYER-SCOPE-001: match payload bytes against the automaton that owns
    // the rule layer this event belongs to, not against every rule at once.
    // RULE-LAYER-FAILCLOSED-001: after the first layered swap, a configured but
    // unavailable layer yields no automaton; the legacy single-AC fallback is
    // valid only before that swap (and for the single-automaton tests).
    const layer_idx = ruleLayerIndexForSource(ev.source, ev.kind);
    const selection = resolveRuleAutomaton(
        ev.source,
        ev.kind,
        state.g_layered_rules_active,
        state.g_active_ac,
        state.g_layer_ac,
        state.g_layer_rule_count,
        qe.payload_len > 0,
        &state.g_ac_skipped_unavailable_layer,
    );
    active_ac = selection.automaton;
    l4_count = @min(state.g_l4_rule_count, l4.MAX_RULES);
    if (l4_count > 0) {
        @memcpy(l4_rules[0..l4_count], state.g_l4_rules[0..l4_count]);
    }
    state.g_ac_mutex.unlock();

    // The host_net payload is a short observation string, not packet bytes:
    // running the AC matcher over it would fabricate detections from text
    // that never crossed the wire. A source with no rule layer is in the same
    // position, and is counted rather than quietly matched against another
    // layer's rules.
    if (qe.payload_len > 0 and ev.source != .capture_host_net and layer_idx == null and active_ac == null) {
        _ = state.g_ac_skipped_unknown_source.fetchAdd(1, .monotonic);
    }
    if (qe.payload_len > 0 and ev.source != .capture_host_net and active_ac != null) {
        if (active_ac) |the_ac| {
            const payload_slice = qe.payload[0..qe.payload_len];
            // GAP-015: matchFirst, not match. The pipeline consumes only
            // matches[0] (pinned identical by the equivalence test), so the
            // heap-allocating full enumeration is pure tail latency: one
            // page-allocator ArrayList growth plus free, per event, at
            // hundreds of events/sec on the single consumer thread.
            if (the_ac.matchFirst(payload_slice)) |first| {
                matched_rule_id = first.rule_id;
                // Persist the detector result onto the canonical event before
                // policy, audit, and forensic stages. Previously the local
                // variable was updated but ev.rule_id stayed zero, so the
                // audit line and forensic record lost detection identity.
                ev.rule_id = matched_rule_id;
                ev.kind = .signature_match;
                _ = state.g_pipeline_detections.fetchAdd(1, .monotonic);
                state.recordRuleFire(matched_rule_id); // OBSERVABILITY-001
            }
        }
    }

    // L4 predicate matching. The AC owns payload bytes; layer=="L4" rules
    // own packet metadata (protocol, exact TCP flags, target ports) and never
    // enter the AC. Both Npcap acquisition paths (direct Zig callback and
    // canonical Go Nose through the ContextFlags transport lane) supply
    // trustworthy flags. RULE-COVERAGE-001: outbound WFP rows now also carry
    // kernel-observed flags through the same ContextFlags lane; inbound WFP
    // has no flags evidence and leaves the sidecar 0. Producers without flag
    // evidence therefore cannot match exact-flags rules on zero-filled data,
    // while PROTO: rules (R9002) can evaluate on any network source.
    if (matched_rule_id == 0 and l4_count > 0 and
        (ev.source == .capture_npcap or ev.source == .capture_wfp))
    {
        for (l4_rules[0..l4_count]) |rule| {
            if (!l4.matches(&rule, ev.src_port, ev.dst_port, ev.protocol, qe.tcp_flags, qe.payload_len)) continue;

            // Rate/window rules emit one detection per source/window at the
            // threshold. Per-packet rules skip this branch and retain the
            // pre-existing every-matching-packet behavior.
            if (rule.rate_mode != .none) {
                state.g_l4_rate_mutex.lock();
                const rate_hit = state.g_l4_rate.observe(
                    &rule,
                    src_ip_bytes,
                    is_ipv6,
                    ev.dst_port,
                    now_ms,
                );
                state.g_l4_rate_mutex.unlock();
                if (!rate_hit) continue;
            }

            matched_rule_id = rule.rule_id;
            ev.rule_id = matched_rule_id;
            ev.kind = .signature_match;
            _ = state.g_pipeline_detections.fetchAdd(1, .monotonic);
            state.recordRuleFire(matched_rule_id); // OBSERVABILITY-001
            break;
        }
    }

    // IDS-L7-003: both the direct Npcap callback and the Go Nose v3
    // ContextFlags lane carry a full Ethernet payload (the canonical
    // npcap_sensor source maps to .capture_npcap). Extract the transport
    // payload defensively and run the existing
    // protocol checks as observe-only evidence. Do not populate
    // matched_rule_id: protocol anomalies must not enter policy, PEP, or
    // ActionDispatcher. Their stable rule ID is carried by the event and IDS
    // Evidence Receipt/forensic path only.
    if (ev.source == .capture_npcap and qe.payload_len > 0) {
        if (l7_payload.extractEthernet(qe.payload[0..qe.payload_len])) |payload| {
            var dns_name_scratch: [256]u8 = undefined;
            if (proto_anomaly.inspect(ev.protocol, ev.src_port, ev.dst_port, payload, &dns_name_scratch)) |anomaly| {
                protocol_anomaly_rule_id = proto_anomaly.ruleId(anomaly.kind);
                ev.rule_id = protocol_anomaly_rule_id;
                ev.kind = .protocol_anomaly;
                ev.severity = @enumFromInt(@min(anomaly.severity, @as(u8, 7)));
                _ = state.g_pipeline_detections.fetchAdd(1, .monotonic);
                state.recordRuleFire(protocol_anomaly_rule_id); // OBSERVABILITY-001
            }
        }
    }
    // IDS-HOST-004: host adapters may provide a detector rule identity on the
    // canonical event. Keep it out of matched_rule_id so host evidence cannot
    // enter policy, threat tracking, PEP, or ActionDispatcher by convenience.
    const host_detector_rule_id = hostDetectorRuleId(ev);
    t_prev = markStage(.flow_to_detection, t_prev);

    // 2b. Correlation (multi-event rules). A correlation hit on an event
    // with no signature match is carried as detection identity so threat
    // tracking, policy, and forensics see one coherent result. Correlation
    // rule IDs live in the 9000 block, outside the FNV-1a signature space
    // used by rule_loader hashes. Observe-only: hits count and escalate
    // severity, they never invent host effects.
    if (shouldObserveCorrelation(ev.source)) {
        if (observeCorrelationCounted(corr, ev)) |corr_rule_id| {
            if (matched_rule_id == 0) {
                matched_rule_id = corr_rule_id;
                ev.rule_id = corr_rule_id;
                ev.kind = .correlation_match;
                ev.severity = .alert;
                _ = state.g_pipeline_detections.fetchAdd(1, .monotonic);
                state.recordRuleFire(corr_rule_id); // OBSERVABILITY-001
                _ = state.g_pipeline_correlations.fetchAdd(1, .monotonic);
            }
        }
    }

    // 3. Anomaly detection over a real per-event signal (Tier-1 depth).
    // metric_kind=2 observes payload bytes through the EWMA baseline. A
    // z-score hit is counted only: anomalies never create incidents or
    // enforcement in observe-only mode, they enrich the metrics/forensic
    // picture that operators and the Kali probes validate against.
    // V6-DETECT-037: baseline identity follows the queue sidecars (full
    // 16B for v2, zero-padded u32 otherwise) — same rule as the flow key.
    const anom_key_bytes = anom.EntityKey{ .src_ip = anom.entityKeyBytes(qe.src_ipv6, ev.src_ip), .metric_kind = 2 }; // 2 = payload bytes
    const anom_bytes: f64 = @floatFromInt(qe.payload_len);
    if (observeAnomalyCounted(ad, anom_key_bytes, anom_bytes)) |z_score| {
        _ = z_score;
        // ANOM-COUNT-035: the detector already counted this emission in
        // ad.anomalies_emitted. The only other counter touched here is the
        // live metrics feed (diag.metrics.anomalies_detected -> snapshot);
        // the write-only g_pipeline_anomalies global is gone.
        diag.metrics.anomalies_detected.inc();
    }

    // 4. Threat tracking (if detection matched). Host telemetry is evidence-
    // only and must not affect threat scores or open runtime incidents.
    // Capture incident result — escalate severity when threshold crossed
    var active_incident: ?tracker.Incident = null;
    var ev_severity = ev.severity; // track severity escalation
    if (matched_rule_id != 0 and !isHostTelemetrySource(ev.source)) {
        if (observeThreatCounted(tt, ev, 10)) |inc| {
            // Incident created: threat score crossed threshold
            active_incident = inc.*;
            // Escalate event severity to incident severity
            ev_severity = inc.severity;
            _ = state.g_pipeline_detections.fetchAdd(1, .monotonic); // incident = significant detection
            _ = state.g_incidents_total.fetchAdd(1, .monotonic); // track total incidents
            _ = state.g_incidents_open.fetchAdd(1, .monotonic); // track open incidents
        }
    }

    // FE-DEF-095a / DEFCON-SEVERITY-001: daemon-owned DEFCON inputs. Counted
    // once per matched event at final (possibly incident-escalated) severity
    // — never from file contents. Feeds control/defcon.zig via healthJson.
    // The bands follow brainSeverity (alert/error -> High, warning/notice ->
    // Medium); informational matches are not a threat input at all, which is
    // what keeps a busy-but-clean host at SAFE.
    if (matched_rule_id != 0 and !isHostTelemetrySource(ev.source)) {
        switch (ev_severity) {
            .critical, .emergency => _ = state.g_critical_detections.fetchAdd(1, .monotonic),
            .alert, .@"error" => _ = state.g_high_detections.fetchAdd(1, .monotonic),
            .warning, .notice => _ = state.g_medium_detections.fetchAdd(1, .monotonic),
            else => {},
        }
    }

    const detection_rule_id = if (matched_rule_id != 0)
        matched_rule_id
    else if (protocol_anomaly_rule_id != 0)
        protocol_anomaly_rule_id
    else
        host_detector_rule_id;

    // Record detection result in trace
    decision_trace.setDetection(
        detection_rule_id,
        if (active_incident) |inc| @as(u64, inc.id) else @as(u64, 0),
        if (active_incident) |inc| @as(u8, @intFromEnum(inc.severity)) else @as(u8, 0),
    );

    // XDR-WIRE-001: advisory evidence feed. Detection-identity events
    // (rule_id != 0) are classified into the XDR evidence fabric; the result
    // is a read-only advisory summary exposed via xdr.list. This call
    // consumes nothing and authorizes nothing: DEFCON, threat scoring,
    // policy, PEP and ActionDispatcher never read the fabric.
    // XDR-005-A: host socket observations have no detection identity, so
    // they enter through the host-only pending gate instead. That gate can
    // join a recent network incident but never opens one by itself.
    // XDR-RECEIPT-002: when the advisory decision freezes (multi-source),
    // the observation batch is recorded to the forensic ring under an IDS
    // Evidence Receipt (recording-only, replay-verifiable). Receipt
    // persistence never feeds policy/PEP/DEFCON under any circumstances.
    const host_obs = isXdrHostSocketObservation(ev, qe.src_ipv6);
    if (detection_rule_id != 0 or host_obs) {
        var xdr_entity: [64]u8 = undefined;
        const entity = xdrEntityKey(qe.src_ipv6, ev.src_ip, &xdr_entity);
        if (entity.len > 0) {
            var xdr_out: xdr_runtime.ObserveOutcome = .{};
            if (host_obs and detection_rule_id == 0) {
                _ = xdr_runtime.observeHostObservation(&xdr_out, entity, @intFromEnum(ev_severity), ev);
            } else if (xdr_runtime.categoryForSource(ev.source)) |xdr_cat| {
                _ = xdr_runtime.observeEvent(&xdr_out, xdr_cat, entity, @intFromEnum(ev_severity), ev);
            }
            _ = recordXdrAdvisoryReceipt(forensic_ring, &xdr_out, ev);
        }
    } else if (xdr_runtime.hasWaitingHost() and xdr_runtime.categoryForSource(ev.source) == .network) {
        // XDR-JOIN-071: a host socket observation is waiting for network
        // evidence on this entity. Admit a network packet for it as the
        // second source even without a detection identity. Try the source
        // endpoint first, then the destination, so inbound and outbound
        // flows both resolve to the peer the host actually connected to.
        var xdr_entity: [64]u8 = undefined;
        const src_entity = xdrEntityKey(qe.src_ipv6, ev.src_ip, &xdr_entity);
        xdr_runtime.noteNetworkEvent(src_entity.len);
        var xdr_out: xdr_runtime.ObserveOutcome = .{};
        var joined = false;
        if (src_entity.len > 0) {
            joined = xdr_runtime.tryJoinPendingNetwork(&xdr_out, src_entity, @intFromEnum(ev_severity), ev);
        }
        if (!joined) {
            var dst_buf: [64]u8 = undefined;
            const dst_entity = xdrEntityKey(qe.dst_ipv6, ev.dst_ip, &dst_buf);
            if (dst_entity.len > 0) {
                _ = xdr_runtime.tryJoinPendingNetwork(&xdr_out, dst_entity, @intFromEnum(ev_severity), ev);
            }
        }
        _ = recordXdrAdvisoryReceipt(forensic_ring, &xdr_out, ev);
    }
    t_prev = markStage(.detection_to_correlation, t_prev);

    // 5. Policy evaluation — use escalated severity for policy matching.
    // Host-source detections can be recorded, but never authorize host effects.
    var policy_action: policy.Action = .pass;
    var matched_policy: ?policy.Policy = null;
    ev_copy.severity = ev_severity;
    const eval_ctx = policy.EvalContext{ .ev = &ev_copy };
    // Protocol anomalies are evidence-only. A nonzero event rule_id is useful
    // for receipts, but must not by itself authorize policy evaluation.
    // POLICY-MUTATE-001: the privileged enable/disable gate moves ONLY the
    // evidence verdict below. The rule match, severity, forensic record and
    // the PEP assessment branch further down are unchanged whether the verdict
    // is on or off. A live set published by policy.reload replaces the startup
    // set; it is immutable while published, so this load cannot race a swap.
    if (matched_rule_id != 0) {
        if (state.effectivePolicySet(ps)) |eval_ps| {
            const host_source = isHostTelemetrySource(ev.source);
            // POLICY-HOST-ADVISORY-071: host telemetry may match read-only
            // policies (pass/log/alert) so the advisory count reflects real
            // evidence, but it can never select a host-mutating policy.
            // `matched_policy` therefore stays network-only and the PEP /
            // ActionDispatcher path is unreachable for host sources.
            if (eval_ps.evaluateForSource(eval_ctx, !host_source)) |pol| {
                _ = state.g_pipeline_policies_matched.fetchAdd(1, .monotonic);
                // Record policy match in trace (Policy has no version field; use 1)
                decision_trace.setPolicy(pol.id, 1);
                if (!host_source) {
                    matched_policy = pol;
                    policy_action = pol.action;
                }
            }
        }
    }
    t_prev = markStage(.correlation_to_policy, t_prev);

    // 6. Policy assessment. The normal production path is evidence-only:
    // assessment has no host-effect receipt and never reaches ActionDispatcher.
    // The separately compiled lab gate retains its isolated enforcement path.
    var pep_decision: pep.PepDecision = .allow;
    var confirmed_effect = false;
    var pep_req_id: u64 = 0;
    var receipt_filter_id: u64 = 0;
    if (matched_policy) |pol| {
        // Unique PEP request ID (not event_id)
        pep_req_id = state.g_pep_request_id.fetchAdd(1, .monotonic) + 1;
        if (state.g_prevention_gate_open) {
            // SLICE-C-LAB: only a build compiled with the opt-in lab gate may
            // enter this legacy host-effect path.
            pep_decision = pep_enf.enforce(
                &ev_copy,
                pol,
                state.g_runtime_pid,
                state.g_runtime_capability_mask,
                pep_req_id,
                true,
            );
            confirmed_effect = dispatcher.ActionDispatcher.dispatchWithReceipt(
                &ev_copy,
                pol,
                pep_decision,
                pep_enf,
                pep_enf.lastReceipt(),
            );
            if (confirmed_effect) {
                if (pep_enf.lastReceipt()) |r| {
                    receipt_filter_id = r.filter_id;
                }
            }
        } else {
            pep_decision = pep.assessmentVerdict(pep_enf.assess(
                &ev_copy,
                pol,
                state.g_runtime_pid,
                state.g_runtime_capability_mask,
                pep_req_id,
            ));
        }
        _ = state.g_pipeline_detections.fetchAdd(1, .monotonic); // policy matched = detection event

        // Record PEP decision in trace
        decision_trace.setPepDecision(pep_req_id, @intFromEnum(pep_decision));
    }
    t_prev = markStage(.policy_to_action, t_prev);

    // Audit trace — every security decision gets a unique audit_id
    const audit_id = state.g_pipeline_audit_id.fetchAdd(1, .monotonic);
    decision_trace.setAuditId(audit_id);

    // Structured audit log from trace.
    // QLOSS-LOG-VERBOSE: this line is emitted for EVERY processed event. On
    // the production host the allow-only rows (rule=0 policy=0) produced
    // ~5,300 lines/second and ~55 GB/day of diagnostic output, which the
    // rotation cap then churned through every ~100 s. Allow rows with no
    // policy match are still audited (audit_id, decision trace, forensic
    // ring) but are no longer persisted at info level.
    diag.Logger.log(auditLevelFor(matched_policy != null, pep_decision), "AUDIT trace_id={} audit_id={} event_id={} rule={} incident={} policy={} pep_req={} decision={s} result={s} src={x}:{d} dst={x}:{d} proto={d}", .{
        decision_trace.trace_id,
        audit_id,
        ev.event_id,
        decision_trace.matched_rule_id,
        decision_trace.incident_id,
        decision_trace.policy_id,
        decision_trace.pep_request_id,
        @tagName(pep_decision),
        @tagName(@as(trace_mod.TraceResult, @enumFromInt(decision_trace.result))),
        ev.src_ip,
        ev.src_port,
        ev.dst_ip,
        ev.dst_port,
        ev.protocol,
    });

    // 7. Forensic recording (captures full pipeline result)
    // QLOSS-CONSUMER-001: this step used to report one number, so a 28 ms stall
    // could belong to the append, the hash read-back or the receipt. Time each
    // part separately; the three extra clock reads cost ~90 ns per event and
    // are the only new work on this path.
    const t_forensic_0 = clock.nowNs();
    const forensic_seq = appendForensicRecord(
        forensic_ring,
        qe,
        ev,
        audit_id,
        if (matched_policy) |pol| pol.id else @as(u32, 0),
        @intFromEnum(pep_decision),
        @intFromEnum(ev_copy.severity),
    );
    const t_forensic_1 = clock.nowNs();
    if (forensic_seq != 0) {
        _ = state.g_forensic_records_written.fetchAdd(1, .monotonic);
    }
    // IDS-INT-001: issue a recording-only receipt after the forensic writer
    // accepts the exact detection record and its authenticated hash is read
    // back. This never represents a host effect or an enforcement receipt.
    var ids_evidence_receipt: ?ids_receipt.Receipt = null;
    var t_forensic_2 = t_forensic_1;
    var t_forensic_3 = t_forensic_1;
    if (detection_rule_id != 0 and forensic_seq != 0) {
        const record_hash = forensic_ring.recordHash(forensic_seq);
        t_forensic_2 = clock.nowNs();
        if (record_hash) |hash| {
            ids_evidence_receipt = ids_receipt.issue(ev, forensic_seq, hash, ids_receipt.RUNTIME_DETECTOR_ID, ids_receipt.RUNTIME_DETECTOR_VERSION, 100);
        }
        t_forensic_3 = clock.nowNs();
    }
    _ = markStage(.action_to_forensic, t_prev);
    state.g_perf_mutex.lock();
    state.g_perf.observe(.forensic_append, @intCast(t_forensic_1 - t_forensic_0));
    state.g_perf.observe(.forensic_hash, @intCast(t_forensic_2 - t_forensic_1));
    state.g_perf.observe(.receipt_issue, @intCast(t_forensic_3 - t_forensic_2));
    state.g_perf_mutex.unlock();

    // 8. SIEM forwarding (detections only; observe path, never host effects).
    // Zero-cost when uninitialized: one bool check. The forwarder duplicates
    // all strings, so stack buffers below never escape this call.
    if (siem_mod.isEnabled()) {
        siemForward(ev, detection_rule_id, ev_severity, policy_action, qe.src_ipv6, qe.dst_ipv6);
        if (siem_mod.shouldFlush()) siem_mod.flush();
    }

    // 9. Tier-2 brain inspection (detections only, AEGIS_BRAIN=1).
    // Fire-and-forget UDP offer for deep inspection; findings return via
    // the opt-in sensor pipe. Advisory only: never blocks, enforces, or
    // gates detection. Zero-cost when the loop is closed (one bool check).
    if (state.g_brain_enabled.load(.acquire)) {
        brainInspect(ev, detection_rule_id, ev_severity, policy_action);
    }

    // 10. Evidence-log projection (detections only, on by default).
    // BE-EVI-097: appends one NDJSON line per detection to
    // logs/aegis_core.ndjson — the file the whole frontend fleet tails.
    // Drop-on-error by construction (forensic_log.log never raises); the
    // forensic ring above stays the detection record.
    if (detection_rule_id != 0 and state.g_evidence_log_enabled) {
        evidenceLog(ev, detection_rule_id, ev_severity, policy_action, matched_policy, confirmed_effect, pep_decision, receipt_filter_id, pep_req_id, decision_trace.trace_id, audit_id, qe.payload[0..qe.payload_len], qe.src_ipv6, qe.dst_ipv6, qe.source_event_id, ids_evidence_receipt);
    }

    // 11. ALERT-FILE-001: one LOCAL NDJSON alert line per detection.
    // Independent of evidence-log and SIEM (both may be off); fixed file path
    // only, no egress. Advisory: never a host-effect or enforcement claim.
    if (detection_rule_id != 0) {
        alertAppend(ev, detection_rule_id, ev_severity, policy_action, decision_trace.trace_id, audit_id, qe.src_ipv6, qe.dst_ipv6, qe.producer, qe.source_event_id);
    }
}

/// Project one detection onto the local alert file. Bounded fields only;
/// no payload bytes are emitted. ALERT-FILE-001.
fn alertAppend(ev: *const event.IpcEvent, rule_id: u32, severity: event.EventSeverity, action: policy.Action, trace_id: u64, audit_id: u64, src6: ?[16]u8, dst6: ?[16]u8, producer: ?producer_identity.ProducerIdentity, source_event_id: ?u64) void {
    if (rule_id == 0) return;
    var src_buf: [48]u8 = undefined;
    var dst_buf: [48]u8 = undefined;
    // Both IPv4 buffers must live at function scope: the slices passed to
    // append() point into them and are used after the if/else resolves.
    var ip4_src_buf: [15]u8 = undefined;
    var ip4_dst_buf: [15]u8 = undefined;
    const src = if (src6) |s6| formatIp6(s6, &src_buf) else alert_log.formatIp4(&ip4_src_buf, ev.src_ip);
    const dst = if (dst6) |d6| formatIp6(d6, &dst_buf) else alert_log.formatIp4(&ip4_dst_buf, ev.dst_ip);
    const producer_sequence: ?u64 = if (producer) |p| p.capture_sequence else null;
    const producer_epoch: ?u32 = if (producer) |p| p.producer_epoch else null;
    const producer_generation: ?u32 = if (producer) |p| p.producer_generation else null;
    const producer_interface: ?u32 = if (producer) |p| p.interface_id else null;
    var runtime_id_buf: [32]u8 = undefined;
    const runtime_id = runtime_identity.formatHex(runtime_identity.current(), &runtime_id_buf);
    _ = alert_log.append(.{
        .ts_ms = @intCast(@min(ev.timestamp_ns / 1_000_000, @as(u64, @intCast(std.math.maxInt(i64))))),
        .event_id = ev.event_id,
        .runtime_id = runtime_id,
        .source_event_id = source_event_id,
        .rule_id = rule_id,
        .severity = @intFromEnum(severity),
        .action = @tagName(action),
        .status = "observed",
        .src_ip = src,
        .dst_ip = dst,
        .src_port = ev.src_port,
        .dst_port = ev.dst_port,
        .protocol = ev.protocol,
        .evidence = "local detection alert; no host effect",
        .trace_id = trace_id,
        .audit_id = audit_id,
        .producer_capture_sequence = producer_sequence,
        .producer_epoch = producer_epoch,
        .producer_generation = producer_generation,
        .producer_interface_id = producer_interface,
    });
}

/// Project one detection onto the evidence NDJSON log (BE-EVI-097).
/// Field contract: forensic_log.zig header (schema v1). The enforced
/// claim rides ONLY on the dispatcher's provider-read-back verdict with
/// the full receipt set; everything else is observed/unconfirmed.
fn evidenceLog(
    ev: *const event.IpcEvent,
    rule_id: u32,
    severity: event.EventSeverity,
    action: policy.Action,
    matched_policy: ?policy.Policy,
    confirmed: bool,
    decision_kind: pep.PepDecision,
    filter_id: u64,
    pep_req_id: u64,
    trace_id: u64,
    audit_id: u64,
    payload: []const u8,
    src6: ?[16]u8,
    dst6: ?[16]u8,
    source_event_id: ?u64,
    ids_evidence_receipt: ?ids_receipt.Receipt,
) void {
    const log_level: forensic_log.LogLevel = switch (severity) {
        .critical, .emergency => .critical,
        .alert, .@"error" => .@"error",
        .warning, .notice => .warn,
        else => .info,
    };
    var rule_buf: [11]u8 = undefined;
    const rule = std.fmt.bufPrint(&rule_buf, "{d}", .{rule_id}) catch return;
    var src6_buf: [48]u8 = undefined;
    var dst6_buf: [48]u8 = undefined;
    var ids_hash_buf: [ids_receipt.HASH_BYTES * 2]u8 = undefined;
    const src_ip6: ?[]const u8 = if (src6) |s6| formatIp6(s6, &src6_buf) else null;
    const dst_ip6: ?[]const u8 = if (dst6) |d6| formatIp6(d6, &dst6_buf) else null;
    const ids_hash: ?[]const u8 = if (ids_evidence_receipt) |r| formatReceiptHash(r.forensic_hash, &ids_hash_buf) else null;
    var runtime_id_buf: [32]u8 = undefined;
    const runtime_id = runtime_identity.formatHex(runtime_identity.current(), &runtime_id_buf);
    forensic_log.log(.{
        .level = log_level,
        .event = evidenceEventName(ev.kind, confirmed, decision_kind),
        .rule = rule,
        .src_ip = ev.src_ip,
        .src_ipv6 = src_ip6,
        .dst_ipv6 = dst_ip6,
        .src_port = ev.src_port,
        .session_id = ev.flow_id,
        .payload_preview = payload,
        .policy = @tagName(action),
        .policy_id = if (matched_policy) |pol| pol.id else null,
        .runtime_id = runtime_id,
        .event_id = ev.event_id,
        .source_event_id = source_event_id,
        .trace_id = trace_id,
        .audit_id = audit_id,
        .enforcement_status = if (confirmed) "enforced" else "observed",
        .host_effect_confirmed = confirmed,
        .filter_id = filter_id,
        .request_id = pep_req_id,
        .decision = evidenceDecisionLabel(confirmed, decision_kind),
        .extra = evidenceConfirmationMarker(confirmed, decision_kind),
        .provider = if (confirmed) "wfp" else null,
        .receipt_version = if (confirmed) 1 else 0,
        .ids_receipt_version = if (ids_evidence_receipt != null) ids_receipt.VERSION else 0,
        .ids_receipt_sequence = if (ids_evidence_receipt) |r| r.forensic_sequence else 0,
        .ids_receipt_hash = ids_hash,
    });
}

fn formatReceiptHash(hash: [ids_receipt.HASH_BYTES]u8, output: []u8) []const u8 {
    if (output.len < ids_receipt.HASH_BYTES * 2) return output[0..0];
    const digits = "0123456789abcdef";
    for (hash, 0..) |byte, index| {
        output[index * 2] = digits[byte >> 4];
        output[index * 2 + 1] = digits[byte & 0x0f];
    }
    return output[0 .. ids_receipt.HASH_BYTES * 2];
}

/// The persisted evidence event name. A confirmed quarantine is its own
/// kernel action, not a detection row: operators and the web reader must be
/// able to prove the quarantine from the NDJSON file alone (RB-013).
/// Persisted level for the per-event AUDIT row. Anything that matched a
/// policy or produced a non-allow verdict stays at info so the security
/// trail is unchanged; pure allow-with-no-match rows drop to debug, where the
/// default info level filters them out of the persisted stream.
pub fn auditLevelFor(policy_matched: bool, decision: pep.PepDecision) diag.Level {
    if (policy_matched or decision != .allow) return .info;
    return .debug;
}

fn evidenceEventName(kind: event.EventKind, confirmed: bool, decision: pep.PepDecision) []const u8 {
    if (confirmed and decision == .quarantine) return "action_quarantine";
    return @tagName(kind);
}

/// The receipt decision vocabulary readers validate. Never label a
/// quarantine receipt as a block; an unconfirmed action has no decision.
fn evidenceDecisionLabel(confirmed: bool, decision: pep.PepDecision) ?[]const u8 {
    if (!confirmed) return null;
    return switch (decision) {
        .block => "block",
        .quarantine => "quarantine",
        else => null,
    };
}

/// Stable grep marker for a receipt-verified quarantine. Additive to the
/// evidence schema (the generic `extra` field is ignored by old readers).
fn evidenceConfirmationMarker(confirmed: bool, decision: pep.PepDecision) ?[]const u8 {
    if (confirmed and decision == .quarantine) return "QUARANTINED_CONFIRMED";
    return null;
}

/// Stamp the flow table's identity onto the event (FLOW-ID-051).
/// The table mints a fresh id per flow incarnation (reused slots get a new
/// id on occupy), so downstream keyed state (threat tracker, PEP request)
/// never shares a scoreboard across flows. Single pipeline thread owns ft;
/// the id is immutable once occupied, so the post-unlock read is safe.
fn assignFlowId(ft: *flow.FlowTable, ev: *event.IpcEvent, key: flow.FlowKey) void {
    ev.flow_id = ft.lookupOrCreate(key, ev.timestamp_ns).stats.flow_id;
}

/// Offer one detection to the Tier-2 brain over UDP (Case-1 document:
/// the brain verifies instead of re-scanning). Detections only.
fn brainInspect(ev: *const event.IpcEvent, rule_id: u32, severity: event.EventSeverity, action: policy.Action) void {
    if (rule_id == 0) return;
    var src_buf: [16]u8 = undefined;
    const src = std.fmt.bufPrint(&src_buf, "{}.{}.{}.{}", .{
        (ev.src_ip >> 24) & 0xFF, (ev.src_ip >> 16) & 0xFF, (ev.src_ip >> 8) & 0xFF, ev.src_ip & 0xFF,
    }) catch return;
    const msg = struct {
        // CONTRACT-11 v2: the offer declares its wire version so the Brain
        // can negotiate instead of guessing at an unversioned document.
        v: u32,
        source: []const u8,
        src_ip: []const u8,
        attack_type: []const u8,
        policy: []const u8,
        severity: []const u8,
        rule_id: u32,
    }{
        .v = 2,
        .source = "zig_pipeline",
        .src_ip = src,
        .attack_type = @tagName(ev.kind),
        .policy = @tagName(action),
        .severity = brainSeverity(severity),
        .rule_id = rule_id,
    };
    brain_mod.sendToBrain(std.heap.page_allocator, @TypeOf(msg), msg);
}

/// Map pipeline severity onto the brain's Low/Medium/High/Critical vocabulary.
fn brainSeverity(severity: event.EventSeverity) []const u8 {
    return switch (severity) {
        .critical, .emergency => "Critical",
        .alert, .@"error" => "High",
        .warning, .notice => "Medium",
        else => "Low",
    };
}

/// Format one detection for the SIEM forwarder. Detections only
/// (matched_rule_id == 0 means no signal worth forwarding).
/// FOR-V6A: v6 sidecars (when present) render as full text form. The old
/// code printed the u32 prefix as a dotted quad, disguising a v6 source
/// as a v4 address on the only wired forensic string path.
fn formatIp6(addr: [16]u8, buf: *[48]u8) []const u8 {
    return forensic.formatIpv6(addr, buf);
}

fn siemForward(ev: *const event.IpcEvent, rule_id: u32, severity: event.EventSeverity, action: policy.Action, src6: ?[16]u8, dst6: ?[16]u8) void {
    if (rule_id == 0) return;
    var src_buf: [48]u8 = undefined;
    var dst_buf: [48]u8 = undefined;
    var rule_buf: [11]u8 = undefined;
    var proto_buf: [4]u8 = undefined;
    const src = if (src6) |s6| formatIp6(s6, &src_buf) else std.fmt.bufPrint(&src_buf, "{}.{}.{}.{}", .{
        (ev.src_ip >> 24) & 0xFF, (ev.src_ip >> 16) & 0xFF, (ev.src_ip >> 8) & 0xFF, ev.src_ip & 0xFF,
    }) catch return;
    const dst = if (dst6) |d6| formatIp6(d6, &dst_buf) else std.fmt.bufPrint(&dst_buf, "{}.{}.{}.{}", .{
        (ev.dst_ip >> 24) & 0xFF, (ev.dst_ip >> 16) & 0xFF, (ev.dst_ip >> 8) & 0xFF, ev.dst_ip & 0xFF,
    }) catch return;
    const rule = std.fmt.bufPrint(&rule_buf, "{}", .{rule_id}) catch return;
    const proto: []const u8 = if (ev.protocol == 6) "TCP" else if (ev.protocol == 17) "UDP" else if (ev.protocol == 1) "ICMP" else std.fmt.bufPrint(&proto_buf, "{}", .{ev.protocol}) catch return;
    siem_mod.forwardEvent(.{
        // GAP-016: saturating timestamp (threat_tracker rationale applies
        // here too — the cast below executes per detection even with SIEM
        // off, since the struct builds before the forward no-op).
        .timestamp = @as(i64, @intCast(@min(ev.timestamp_ns / 1_000_000, @as(u64, @intCast(std.math.maxInt(i64)))))),
        .attack_type = @tagName(ev.kind),
        .src_ip = src,
        .dst_ip = dst,
        .src_port = ev.src_port,
        .dst_port = ev.dst_port,
        .protocol = proto,
        .severity = @tagName(severity),
        .policy = @tagName(action),
        .rule_id = rule,
        .status = "DETECTED",
        .payload = "",
    });
}

// ============================================================
// Tests (T1-SIEM-022)
// ============================================================

test "auditLevelFor keeps matched and non-allow rows at info" {
    // Allow-with-no-match is the per-packet noise that filled the log; it must
    // stay below the default info level.
    try std.testing.expectEqual(diag.Level.debug, auditLevelFor(false, .allow));
    // Any matched policy keeps the row, whatever the verdict.
    try std.testing.expectEqual(diag.Level.info, auditLevelFor(true, .allow));
    // Any non-allow verdict keeps the row even without a policy match.
    for ([_]pep.PepDecision{ .block, .rate_limit, .quarantine, .escalate, .drop }) |d| {
        try std.testing.expectEqual(diag.Level.info, auditLevelFor(false, d));
        try std.testing.expectEqual(diag.Level.info, auditLevelFor(true, d));
    }
}

test "siemForward buffers detections and ignores non-detections" {
    const dest = "siem_pipeline_probe.json";
    defer std.fs.cwd().deleteFile(dest) catch {};
    if (siem_mod.isInitialized()) siem_mod.shutdown();
    siem_mod.init(std.testing.allocator, .{ .enabled = true, .destination = dest });
    defer siem_mod.shutdown();

    var ev = event.IpcEvent.init(.packet_captured);
    ev.src_ip = 0xC0A80164;
    ev.dst_ip = 0x0A000001;
    ev.src_port = 1234;
    ev.dst_port = 80;
    ev.protocol = 6;
    siemForward(&ev, 0, .info, .pass, null, null);
    try std.testing.expectEqual(@as(u64, 0), siem_mod.getStats().total_events_read);
    siemForward(&ev, 4242, .alert, .alert, null, null);
    try std.testing.expectEqual(@as(u64, 1), siem_mod.getStats().total_events_read);
    siem_mod.flush();
    try std.testing.expectEqual(@as(u64, 1), siem_mod.getStats().total_events_forwarded);
    const body = try std.fs.cwd().readFileAlloc(std.testing.allocator, dest, 65536);
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "4242") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "192.168.1.100") != null);
}

test "siemForward renders v6 sidecars as text, never dotted prefix" {
    // FOR-V6A: a v6 detection used to forward its /32 prefix disguised
    // as a v4 address. With sidecars present the full text form ships.
    const dest = "siem_pipeline_probe_v6.json";
    defer std.fs.cwd().deleteFile(dest) catch {};
    if (siem_mod.isInitialized()) siem_mod.shutdown();
    siem_mod.init(std.testing.allocator, .{ .enabled = true, .destination = dest });
    defer siem_mod.shutdown();

    var ev = event.IpcEvent.init(.packet_captured);
    ev.src_ip = 0x20010DB8; // prefix only — must NOT appear dotted
    ev.dst_ip = 0x20010DB8;
    ev.src_port = 49152;
    ev.dst_port = 443;
    ev.protocol = 6;
    const src6 = [16]u8{ 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
    const dst6 = [16]u8{ 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02 };
    siemForward(&ev, 7777, .alert, .alert, src6, dst6);
    siem_mod.flush();
    const body = try std.fs.cwd().readFileAlloc(std.testing.allocator, dest, 65536);
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "2001:0db8:0000:0000:0000:0000:0000:0001") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "2001:0db8:0000:0000:0000:0000:0000:0002") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "32.1.13.184") == null);
}

test "siemForward clamps hostile timestamps instead of trapping (GAP-016)" {
    // The timestamp cast below executes per detection even with SIEM off
    // (the struct builds before the forward no-op), so a garbage
    // monotonic_ns must saturate, never int3 the pipeline thread.
    var ev = event.IpcEvent.init(.packet_captured);
    ev.timestamp_ns = std.math.maxInt(u64);
    ev.src_ip = 0xC0A80164;
    ev.dst_ip = 0x0A000001;
    siemForward(&ev, 4242, .alert, .alert, null, null);
}

test "RB-013: confirmed quarantine has its own evidence identity" {
    try std.testing.expectEqualStrings("action_quarantine", evidenceEventName(.signature_match, true, .quarantine));
    try std.testing.expectEqualStrings("quarantine", evidenceDecisionLabel(true, .quarantine).?);
    try std.testing.expectEqualStrings("QUARANTINED_CONFIRMED", evidenceConfirmationMarker(true, .quarantine).?);
    // A detection row keeps its rule-kind event and gets no quarantine mark.
    try std.testing.expectEqualStrings("signature_match", evidenceEventName(.signature_match, true, .block));
    try std.testing.expectEqualStrings("block", evidenceDecisionLabel(true, .block).?);
    try std.testing.expect(evidenceConfirmationMarker(true, .block) == null);
    // Unconfirmed actions never claim a decision or a confirmation marker.
    try std.testing.expect(evidenceDecisionLabel(false, .quarantine) == null);
    try std.testing.expect(evidenceConfirmationMarker(false, .quarantine) == null);
}

test "formatIp6 renders full hextets deterministically" {
    var buf: [48]u8 = undefined;
    const loop = [_]u8{0} ** 15 ++ [_]u8{1};
    try std.testing.expectEqualStrings("0000:0000:0000:0000:0000:0000:0000:0001", formatIp6(loop, &buf));
}

test "event processor forensic append preserves queued IPv6 sidecars" {
    var ring = try forensic.ForensicRing.initMemory(std.testing.allocator, 2 * forensic.RECORD_BYTES);
    defer ring.deinit(std.testing.allocator);
    var ev = event.IpcEvent.init(.signature_match);
    ev.event_id = 8080;
    const src6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const dst6 = [16]u8{ 0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
    const body = "queued-v6-payload";
    var qe = queue.QueuedEvent{ .ev = ev };
    @memcpy(qe.payload[0..body.len], body);
    qe.payload_len = body.len;
    qe.src_ipv6 = src6;
    qe.dst_ipv6 = dst6;
    qe.direction = 1;

    _ = appendForensicRecord(&ring, &qe, &ev, 42, 0, 0, 3);
    const raw = ring.readRecord(0, std.testing.allocator) orelse return error.OutOfMemory;
    defer std.testing.allocator.free(raw);
    const view = forensic.decodeRecordPayload(raw) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, body, view.payload);
    try std.testing.expectEqual(src6, view.src_ipv6.?);
    try std.testing.expectEqual(dst6, view.dst_ipv6.?);
    try std.testing.expectEqual(@as(?u8, 1), view.direction);
    try std.testing.expect(forensic.ForensicRing.verifyRecord(raw));
}

test "brainSeverity speaks the brain Low/Medium/High/Critical vocabulary" {
    try std.testing.expectEqualStrings("Critical", brainSeverity(.critical));
    try std.testing.expectEqualStrings("Critical", brainSeverity(.emergency));
    try std.testing.expectEqualStrings("High", brainSeverity(.alert));
    try std.testing.expectEqualStrings("High", brainSeverity(.@"error"));
    try std.testing.expectEqualStrings("Medium", brainSeverity(.warning));
    try std.testing.expectEqualStrings("Medium", brainSeverity(.notice));
    try std.testing.expectEqualStrings("Low", brainSeverity(.info));
    try std.testing.expectEqualStrings("Low", brainSeverity(.trace));
    try std.testing.expectEqualStrings("Low", brainSeverity(.debug));
}

test "assignFlowId stamps stable per-flow identity" {
    // FLOW-ID-051: the same 5-tuple keeps one nonzero id; a different tuple
    // gets another. Without the stamp every event kept flow_id=0 and the
    // threat tracker scored the whole world on shared Flow 0.
    var ft = flow.FlowTable{};
    const k1 = flow.FlowKey.normalize([_]u8{ 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, [_]u8{ 10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 1000, 80, 6, false);
    const k2 = flow.FlowKey.normalize([_]u8{ 10, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, [_]u8{ 10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 1000, 80, 6, false);
    var eva = event.IpcEvent.init(.packet_captured);
    var evb = event.IpcEvent.init(.packet_captured);
    var evc = event.IpcEvent.init(.packet_captured);
    try std.testing.expectEqual(@as(u64, 0), eva.flow_id);
    assignFlowId(&ft, &eva, k1);
    assignFlowId(&ft, &evb, k1);
    assignFlowId(&ft, &evc, k2);
    try std.testing.expect(eva.flow_id != 0);
    try std.testing.expectEqual(eva.flow_id, evb.flow_id);
    try std.testing.expect(evc.flow_id != eva.flow_id);
}

test "stamped flow ids isolate threat incidents per flow" {
    // FLOW-ID-051 end to end at unit level: the stamp feeds the tracker,
    // so a hot flow's incident never implicates a quiet flow — the exact
    // failure when every event carried flow_id=0 on shared Flow 0.
    var ft = flow.FlowTable{};
    var tt = tracker.ThreatTracker.init(std.testing.allocator);
    defer tt.deinit();
    const kh = flow.FlowKey.normalize([_]u8{ 10, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, [_]u8{ 10, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 5000, 443, 6, false);
    const kq = flow.FlowKey.normalize([_]u8{ 10, 9, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, [_]u8{ 10, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 5001, 443, 6, false);
    var evh = event.IpcEvent.init(.signature_match);
    evh.event_id = 101;
    evh.timestamp_ns = 1000;
    var evq = event.IpcEvent.init(.signature_match);
    evq.event_id = 102;
    evq.timestamp_ns = 1000;
    assignFlowId(&ft, &evh, kh);
    assignFlowId(&ft, &evq, kq);
    const inc = try tt.observeFlowThreat(&evh, 100);
    try std.testing.expect(inc != null);
    try std.testing.expectEqual(evh.flow_id, inc.?.flow_id);
    try std.testing.expect(try tt.observeFlowThreat(&evq, 30) == null);
    try std.testing.expectEqual(@as(u32, 1), tt.incident_count);
}

test "brainInspect is a safe no-op without detections or loop" {
    var ev = event.IpcEvent.init(.packet_captured);
    ev.src_ip = 0xC0A80164;
    // Closed loop: formats nothing, sends nothing.
    state.g_brain_enabled.store(false, .release);
    brainInspect(&ev, 4242, .alert, .alert);
    // Open loop without a brain socket: UDP send fails into the bounded
    // spool (or nowhere); must never raise or block the caller.
    state.g_brain_enabled.store(true, .release);
    brainInspect(&ev, 4242, .alert, .alert);
    brainInspect(&ev, 0, .info, .pass);
    state.g_brain_enabled.store(false, .release);
}

test "XDR-005-A: host socket predicate is an exact tuple" {
    var ev = event.IpcEvent.init(.host_socket_observed);
    ev.source = .capture_host_net;
    ev.src_ip = 0xC0A87E0A;

    try std.testing.expect(isXdrHostSocketObservation(&ev, null));
    var entity_buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("v4:192.168.126.10", xdrEntityKey(null, ev.src_ip, &entity_buf));

    // A detection identity is never a host socket observation.
    ev.rule_id = 9001;
    try std.testing.expect(!isXdrHostSocketObservation(&ev, null));
    ev.rule_id = 0;

    // Wrong kind/source are refused.
    ev.kind = .signature_match;
    try std.testing.expect(!isXdrHostSocketObservation(&ev, null));
    ev.kind = .host_socket_observed;
    ev.source = .capture_etw;
    try std.testing.expect(!isXdrHostSocketObservation(&ev, null));
    ev.source = .capture_host_net;

    // No peer address at all is refused; a v6 sidecar is an address.
    ev.src_ip = 0;
    try std.testing.expect(!isXdrHostSocketObservation(&ev, null));
    const v6 = [_]u8{0} ** 16;
    try std.testing.expect(isXdrHostSocketObservation(&ev, v6));

    // Host_net is host telemetry, so policy/threat/policy paths exclude it.
    try std.testing.expect(isHostTelemetrySource(.capture_host_net));
    try std.testing.expectEqual(@as(u32, 0), hostDetectorRuleId(&ev));
}

test "IDS-HOST-004: host detector identity is evidence-only" {
    inline for (.{ event.EventSource.capture_etw, .capture_fim, .capture_registry }) |source| {
        var ev = event.IpcEvent.init(.signature_match);
        ev.source = source;
        ev.rule_id = 0xA001;
        try std.testing.expect(isHostTelemetrySource(source));
        try std.testing.expectEqual(@as(u32, 0xA001), hostDetectorRuleId(&ev));
    }

    // Network detections keep their existing signature path and cannot be
    // misclassified as upstream host detector evidence.
    var network_ev = event.IpcEvent.init(.signature_match);
    network_ev.source = .capture_npcap;
    network_ev.rule_id = 0xB002;
    try std.testing.expect(!isHostTelemetrySource(network_ev.source));
    try std.testing.expectEqual(@as(u32, 0), hostDetectorRuleId(&network_ev));

    // Brain/advisory input is also outside the host detector identity channel.
    network_ev.source = .detection_brain;
    try std.testing.expectEqual(@as(u32, 0), hostDetectorRuleId(&network_ev));
}

test "host telemetry does not receive a fabricated network flow id" {
    inline for (.{ event.EventSource.capture_etw, .capture_fim, .capture_registry, .capture_host_net }) |source| {
        try std.testing.expect(!shouldAssignFlowId(source));
    }

    inline for (.{ event.EventSource.capture_npcap, .capture_wfp, .capture_pipe_monitor }) |source| {
        try std.testing.expect(shouldAssignFlowId(source));
    }
}

test "host telemetry cannot contribute to network correlation windows" {
    inline for (.{ event.EventSource.capture_etw, .capture_fim, .capture_registry, .capture_host_net }) |source| {
        try std.testing.expect(!shouldObserveCorrelation(source));
    }

    inline for (.{ event.EventSource.capture_npcap, .capture_pipe_monitor, .capture_wfp, .detection_brain }) |source| {
        try std.testing.expect(shouldObserveCorrelation(source));
    }
}

/// Main pipeline loop: pops events from queue and processes them.
/// Runs on its own thread in daemon mode.
pub fn pipelineLoop(
    ac: *sig.AhoCorasick,
    ad: *anom.AnomalyDetector,
    ft: *flow.FlowTable,
    corr: *corr_mod.Correlator,
    tt: *tracker.ThreatTracker,
    ps: *policy.PolicySet,
    pep_enf: *pep.PepEnforcer,
    forensic_ring: *forensic.ForensicRing,
    rules_loaded: u32,
    wd_idx: usize, // watchdog thread index
) void {
    diag.info("pipeline loop started (queue size: {})", .{queue.PIPELINE_QUEUE_SIZE});
    state.g_pipeline_ready.store(true, .release);
    defer state.g_pipeline_ready.store(false, .release);

    var since_prune: u32 = 0;
    while (!state.g_stop_requested.load(.acquire)) {
        // Watchdog heartbeat
        state.g_wd.beat(wd_idx);
        // Fault injection — maybe drop processing
        if (state.g_fi.maybeDrop()) {
            state.g_wd.beat(wd_idx); // still beat watchdog on drop
            std.time.sleep(1 * std.time.ns_per_ms);
            continue;
        }

        const maybe_qe = queue.popEvent();
        if (maybe_qe) |qe_val| {
            var qe = qe_val;
            // A1: snapshot the event clock BEFORE fault injection can flip
            // bits in it — prune decisions must never ride corrupted time.
            const prune_now_ns = qe.ev.timestamp_ns;
            // Fault injection — maybe corrupt event
            _ = state.g_fi.maybeCorrupt(&qe.ev);
            // Performance tracking
            const start = clock.nowNs();
            processEvent(&qe, ac, ad, ft, corr, tt, ps, pep_enf, forensic_ring, rules_loaded, hist.Stage.capture_to_decode) catch |err| {
                // OBSERVABILITY-001 (issue #44): the event is already popped.
                // Keep the failure visible. `processEvent` is infallible today,
                // so this counter is defensive and stays at 0 until that changes.
                _ = state.g_pipeline_processing_errors.fetchAdd(1, .monotonic);
                diag.warn("pipeline processing error: {}", .{err});
            };
            state.g_perf_mutex.lock();
            state.g_perf.observe(hist.Stage.capture_to_decode, @intCast(clock.nowNs() - start));
            state.g_perf_mutex.unlock();
            // Bound correlator memory: reap idle windows every 4096 events so
            // spoofed sources cannot grow the window map without bound.
            since_prune += 1;
            if (since_prune >= 4096) {
                since_prune = 0;
                _ = corr.prune(std.time.nanoTimestamp());
                // A1: expire idle incidents + flow state on EVENT clock
                // (prune_now_ns, snapshotted above — the same clock as
                // first_seen/last_seen, never wall-clock, never corrupted).
                // Returns the expired count; this thread owns both the
                // tracker and g_incidents_open, so the decrement cannot
                // underflow or race.
                const expired = tt.pruneExpired(prune_now_ns);
                if (expired > 0) {
                    _ = state.g_incidents_open.fetchSub(expired, .monotonic);
                    diag.info("incident TTL: expired {} idle incidents", .{expired});
                }
                // WD-BEAT-049: drive the watchdog from the one thread that
                // always cycles. Stalls surface as critical diagnostics (and
                // stay listed in pendingAlerts for a future control drain);
                // no health-schema change in this slice.
                const stalled = state.g_wd.check(std.time.nanoTimestamp());
                if (stalled > 0) {
                    diag.critical("WATCHDOG: {d} worker thread(s) stalled past 5s timeout", .{stalled});
                }
            }
        } else {
            // No events — yield briefly
            std.time.sleep(1 * std.time.ns_per_ms);
        }
    }

    diag.info("pipeline loop stopped: processed={}, detections={}, policies_matched={}", .{
        state.g_pipeline_events_processed.load(.acquire),
        state.g_pipeline_detections.load(.acquire),
        state.g_pipeline_policies_matched.load(.acquire),
    });
}

test "RULE-LAYER-FAILCLOSED: unavailable host layer never inherits network rules" {
    var network = try sig.AhoCorasick.init(std.testing.allocator, 10_000);
    defer network.deinit();
    try network.addPattern(9005, "<script>");
    try network.build();

    // Only the network automaton built; file rules are configured but their
    // automaton is unavailable; process and pipe layers are intentionally empty.
    const layers = [_]?*sig.AhoCorasick{ &network, null, null, null };
    const counts = [_]u32{ 1, 1, 0, 0 };
    var unavailable = std.atomic.Value(u64).init(0);

    const fim = resolveRuleAutomaton(.capture_fim, .fim_change, true, &network, layers, counts, true, &unavailable);
    try std.testing.expect(fim.unavailable);
    try std.testing.expect(fim.automaton == null);
    try std.testing.expectEqual(@as(u64, 1), unavailable.load(.acquire));

    const wire = resolveRuleAutomaton(.capture_npcap, .packet_captured, true, &network, layers, counts, true, &unavailable);
    try std.testing.expect(!wire.unavailable);
    try std.testing.expect(wire.automaton != null);
    try std.testing.expect(wire.automaton.?.matchFirst("GET /<script> HTTP/1.1") != null);

    // PROC-LAYER-001: kind wins for process rows. Layer 2 is empty here, so
    // this is a clean no-match, not an unavailable-layer debt.
    const proc_kind = resolveRuleAutomaton(.capture_fim, .etw_process_create, true, &network, layers, counts, true, &unavailable);
    try std.testing.expect(!proc_kind.unavailable);
    try std.testing.expect(proc_kind.automaton == null);

    const empty_layer = resolveRuleAutomaton(.capture_etw, .packet_captured, true, &network, layers, counts, true, &unavailable);
    try std.testing.expect(!empty_layer.unavailable);
    try std.testing.expect(empty_layer.automaton == null);

    const no_payload = resolveRuleAutomaton(.capture_fim, .fim_change, true, &network, layers, counts, false, &unavailable);
    try std.testing.expect(no_payload.unavailable);
    try std.testing.expectEqual(@as(u64, 1), unavailable.load(.acquire));

    const legacy = resolveRuleAutomaton(.capture_fim, .fim_change, false, &network, layers, counts, true, &unavailable);
    try std.testing.expect(!legacy.unavailable);
    try std.testing.expect(legacy.automaton == &network);

    const unowned = resolveRuleAutomaton(.capture_host_net, .packet_captured, true, &network, layers, counts, true, &unavailable);
    try std.testing.expect(!unowned.unavailable);
    try std.testing.expect(unowned.automaton == null);
}

test "RULE-LAYER-SCOPE: each event source maps to its own rule layer" {
    try std.testing.expectEqual(@as(?usize, 0), ruleLayerIndexForSource(.capture_npcap, .packet_captured));
    try std.testing.expectEqual(@as(?usize, 0), ruleLayerIndexForSource(.capture_wfp, .packet_captured));
    try std.testing.expectEqual(@as(?usize, 1), ruleLayerIndexForSource(.capture_fim, .fim_change));
    try std.testing.expectEqual(@as(?usize, 1), ruleLayerIndexForSource(.capture_registry, .reg_change));
    try std.testing.expectEqual(@as(?usize, 2), ruleLayerIndexForSource(.capture_etw, .etw_process_create));
    try std.testing.expectEqual(@as(?usize, 3), ruleLayerIndexForSource(.capture_pipe_monitor, .packet_captured));
    // PROC-LAYER-001: the kind decides for process rows, whichever sensor
    // carried them -- the minifilter is the producer on this host.
    try std.testing.expectEqual(@as(?usize, 2), ruleLayerIndexForSource(.capture_fim, .etw_process_create));
    try std.testing.expectEqual(@as(?usize, 2), ruleLayerIndexForSource(.capture_fim, .etw_process_exit));
    // Sources that carry no wire payload must not inherit the network catalog.
    try std.testing.expectEqual(@as(?usize, null), ruleLayerIndexForSource(.capture_host_net, .packet_captured));
    try std.testing.expectEqual(@as(?usize, null), ruleLayerIndexForSource(.detection_brain, .packet_captured));
    try std.testing.expectEqual(@as(?usize, null), ruleLayerIndexForSource(.system, .packet_captured));
}

test "P4-F6 forced allocation failures move only their named detector counter" {
    var ev = event.IpcEvent.init(.packet_captured);
    ev.src_ip = @bitCast([4]u8{ 192, 0, 2, 10 });

    // Correlator: the matching spec forces getOrPut on the failing allocator.
    {
        const specs = [_]corr_mod.EventSpec{.{ .kind = .packet_captured }};
        const rules = [_]corr_mod.CorrelationRule{.{ .id = 1, .events = &specs }};
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        var corr = corr_mod.Correlator.init(failing.allocator(), &rules);
        defer corr.deinit();
        const before = state.g_correlator_observe_errors.load(.acquire);
        try std.testing.expectEqual(@as(?u32, null), observeCorrelationCounted(&corr, &ev));
        try std.testing.expectEqual(before + 1, state.g_correlator_observe_errors.load(.acquire));
    }

    // Anomaly baseline insertion is the allocation that fails.
    {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        var ad = anom.AnomalyDetector.init(failing.allocator());
        defer ad.deinit();
        const key = anom.EntityKey{ .src_ip = [_]u8{ 192, 0, 2, 10 } ++ [_]u8{0} ** 12, .metric_kind = 2 };
        const before = state.g_anomaly_observe_errors.load(.acquire);
        try std.testing.expectEqual(@as(?f64, null), observeAnomalyCounted(&ad, key, 1.0));
        try std.testing.expectEqual(before + 1, state.g_anomaly_observe_errors.load(.acquire));
    }

    // Threat tracker flow insertion is the allocation that fails.
    {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        var tt = tracker.ThreatTracker.init(failing.allocator());
        defer tt.deinit();
        const before = state.g_threat_tracker_observe_errors.load(.acquire);
        try std.testing.expect(observeThreatCounted(&tt, &ev, 10) == null);
        try std.testing.expectEqual(before + 1, state.g_threat_tracker_observe_errors.load(.acquire));
    }
}
