//! Npcap packet capture: raw packet → IpcEvent conversion and capture thread.
//!
//! packetCallbackWithDlt() converts supported Npcap link types into IpcEvents
//! (with original frame bytes) and pushes them into the pipeline queue.
//! captureThread() drives NpcapAdapter until shutdown.

const std = @import("std");
const event = @import("../contract/event.zig");
const diag = @import("../core/diagnostics.zig");
const npcap = @import("../capture/npcap_adapter.zig");
const state = @import("runtime_state.zig");
const queue = @import("event_queue.zig");

pub const pushEvent = queue.pushEvent;

/// Npcap packet callback — converts raw Ethernet/IP packets into IpcEvent
/// and pushes them into the pipeline queue with full payload bytes.
pub fn packetCallback(ctx: *anyopaque, hdr: *const npcap.pcap_pkthdr, data: []const u8) void {
    packetCallbackWithDlt(ctx, hdr, data, npcap.DLT_EN10MB);
}

const IpFrame = struct {
    offset: usize,
    version: u8,
};

fn ipFrameForDlt(dlt: c_int, data: []const u8) ?IpFrame {
    switch (dlt) {
        npcap.DLT_EN10MB => {
            if (data.len < 14) return null;
            const ether_type = (@as(u16, data[12]) << 8) | data[13];
            return switch (ether_type) {
                0x0800 => .{ .offset = 14, .version = 4 },
                0x86DD => .{ .offset = 14, .version = 6 },
                else => null,
            };
        },
        npcap.DLT_RAW => {
            if (data.len == 0) return null;
            return switch (data[0] >> 4) {
                4 => .{ .offset = 0, .version = 4 },
                6 => .{ .offset = 0, .version = 6 },
                else => null,
            };
        },
        npcap.DLT_NULL, npcap.DLT_LOOP => {
            if (data.len < 4) return null;
            const family = if (dlt == npcap.DLT_NULL)
                @as(u32, data[0]) | (@as(u32, data[1]) << 8) |
                    (@as(u32, data[2]) << 16) | (@as(u32, data[3]) << 24)
            else
                (@as(u32, data[0]) << 24) | (@as(u32, data[1]) << 16) |
                    (@as(u32, data[2]) << 8) | data[3];
            return switch (family) {
                2 => .{ .offset = 4, .version = 4 }, // AF_INET
                23, 24 => .{ .offset = 4, .version = 6 }, // AF_INET6 (Windows/BSD)
                else => null,
            };
        },
        else => return null,
    }
}

fn isSupportedDlt(dlt: c_int) bool {
    return dlt == npcap.DLT_EN10MB or dlt == npcap.DLT_RAW or
        dlt == npcap.DLT_NULL or dlt == npcap.DLT_LOOP;
}

pub fn packetCallbackWithDlt(ctx: *anyopaque, hdr: *const npcap.pcap_pkthdr, data: []const u8, dlt: c_int) void {
    _ = ctx;
    const ip_frame = ipFrameForDlt(dlt, data) orelse return;

    var ev = event.IpcEvent.init(.packet_captured);
    ev.source = .capture_npcap;
    // pcap_pkthdr uses 32-bit signed timeval fields on Windows. Keep the
    // conversion checked so a malformed native header cannot panic the
    // capture thread and silently kill the data plane.
    const ts_sec: i128 = @as(i128, hdr.ts_sec);
    const ts_usec: i128 = @as(i128, hdr.ts_usec);
    const timestamp_ns: i128 = ts_sec * std.time.ns_per_s + ts_usec * 1000;
    ev.timestamp_ns = if (timestamp_ns >= 0 and timestamp_ns <= std.math.maxInt(u64))
        @intCast(timestamp_ns)
    else
        @as(u64, @intCast(@max(@as(i128, 0), std.time.nanoTimestamp())));

    var tcp_flags: u8 = 0;
    var src_ipv6: ?[16]u8 = null;
    var dst_ipv6: ?[16]u8 = null;
    if (ip_frame.version == 4) {
        const ip_offset = ip_frame.offset;
        if (data.len - ip_offset < 20 or data[ip_offset] >> 4 != 4) return;
        const ihl: usize = @as(usize, data[ip_offset] & 0x0F) * 4;
        if (ihl < 20 or data.len - ip_offset < ihl) return;
        const total_len = (@as(u16, data[ip_offset + 2]) << 8) | data[ip_offset + 3];
        if (total_len < ihl) return;
        const ip_end = ip_offset + @min(@as(usize, total_len), data.len - ip_offset);
        ev.protocol = data[ip_offset + 9];
        const src_bytes: [4]u8 = data[ip_offset + 12 .. ip_offset + 16][0..4].*;
        const dst_bytes: [4]u8 = data[ip_offset + 16 .. ip_offset + 20][0..4].*;
        // EVT-201: network-integer (big-endian) convention, identical to Go
        // nose (binary.BigEndian.Uint32). The old @bitCast stored LE memory
        // layout, which the shared projector rendered byte-reversed
        // (192.168.126.10 displayed as 10.126.168.192) and which split
        // flows/joins against Go-sourced events for the same host
        // (JOIN-TRACE-119). Ingress canonicalization: every producer emits
        // BE, so identity is single-convention end to end.
        ev.src_ip = std.mem.readInt(u32, &src_bytes, .big);
        ev.dst_ip = std.mem.readInt(u32, &dst_bytes, .big);

        // Non-initial fragments start with fragment payload, not a transport
        // header. Keep them as network observations but do not invent ports
        // or TCP flags from arbitrary fragment bytes.
        const fragment_offset = (@as(u16, data[ip_offset + 6] & 0x1F) << 8) | data[ip_offset + 7];
        const transport_offset = ip_offset + ihl;
        if (fragment_offset == 0) {
            if ((ev.protocol == 6 or ev.protocol == 17) and ip_end - transport_offset >= 4) {
                ev.src_port = @as(u16, data[transport_offset]) << 8 | data[transport_offset + 1];
                ev.dst_port = @as(u16, data[transport_offset + 2]) << 8 | data[transport_offset + 3];
            }
            tcp_flags = tcpFlagsAt(data[0..ip_end], transport_offset, ev.protocol);
        }
    } else if (ip_frame.version == 6) {
        const ip6_offset = ip_frame.offset;
        if (data.len - ip6_offset < 40 or data[ip6_offset] >> 4 != 6) return;
        const payload_len = (@as(u16, data[ip6_offset + 4]) << 8) | data[ip6_offset + 5];
        const ip_end = ip6_offset + 40 + @min(@as(usize, payload_len), data.len - ip6_offset - 40);
        ev.protocol = data[ip6_offset + 6];
        const src_bytes: [16]u8 = data[ip6_offset + 8 .. ip6_offset + 24][0..16].*;
        const dst_bytes: [16]u8 = data[ip6_offset + 24 .. ip6_offset + 40][0..16].*;
        src_ipv6 = src_bytes;
        dst_ipv6 = dst_bytes;
        // Keep the legacy prefix for IpcEvent compatibility; the queue
        // sidecars retain full IPv6 identity for flow matching and forensics.
        ev.src_ip = std.mem.readInt(u32, src_bytes[0..4], .big);
        ev.dst_ip = std.mem.readInt(u32, dst_bytes[0..4], .big);

        // Parse TCP/UDP ports if applicable
        const transport_offset = ip6_offset + 40;
        if ((ev.protocol == 6 or ev.protocol == 17) and ip_end - transport_offset >= 4) {
            ev.src_port = @as(u16, data[transport_offset]) << 8 | data[transport_offset + 1];
            ev.dst_port = @as(u16, data[transport_offset + 2]) << 8 | data[transport_offset + 3];
        }
        tcp_flags = tcpFlagsAt(data[0..ip_end], transport_offset, ev.protocol);
    }

    ev.payload_len = @intCast(@min(data.len, 65535));
    ev.event_id = diag.metrics.packets_captured.get();

    // Push event + full payload into pipeline queue. tcp_flags is an
    // in-memory sidecar; it never enters the canonical wire event.
    if (!queue.pushEventWithCaptureMetadata(ev, data, src_ipv6, dst_ipv6, tcp_flags, dlt == npcap.DLT_EN10MB)) {
        diag.metrics.events_dropped.inc();
    }
}

/// Read the TCP flags byte at the start of the transport header. Any
/// non-TCP protocol or truncated header yields 0 ("no flag evidence").
fn tcpFlagsAt(data: []const u8, transport_offset: usize, protocol: u8) u8 {
    if (protocol != 6) return 0;
    if (transport_offset + 14 > data.len) return 0;
    return data[transport_offset + 13];
}

test "tcpFlagsAt reads SYN and refuses non-TCP or truncated frames" {
    var frame = [_]u8{0} ** 54; // Ethernet + IPv4 + 20-byte TCP header
    frame[34 + 13] = 0x02; // SYN
    try std.testing.expectEqual(@as(u8, 0x02), tcpFlagsAt(&frame, 34, 6));
    try std.testing.expectEqual(@as(u8, 0), tcpFlagsAt(&frame, 34, 17));
    try std.testing.expectEqual(@as(u8, 0), tcpFlagsAt(frame[0..40], 34, 6));
}

test "packetCallbackWithDlt parses Npcap loopback IPv4 and preserves framing" {
    var frame = [_]u8{0} ** 44;
    frame[0] = 2; // DLT_NULL AF_INET in host byte order
    frame[4] = 0x45;
    frame[6] = 0;
    frame[7] = 40; // IPv4 total length
    frame[13] = 6;
    frame[16] = 10;
    frame[19] = 5;
    frame[20] = 192;
    frame[21] = 168;
    frame[22] = 1;
    frame[23] = 1;
    frame[24] = 0x04;
    frame[25] = 0xD2;
    frame[26] = 0;
    frame[27] = 80;
    frame[37] = 0x02; // TCP SYN
    const hdr = npcap.pcap_pkthdr{ .ts_sec = 1700000000, .ts_usec = 0, .caplen = 44, .len = 44 };

    packetCallbackWithDlt(undefined, &hdr, &frame, npcap.DLT_NULL);
    const qe = queue.popEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 0x0A000005), qe.ev.src_ip);
    try std.testing.expectEqual(@as(u32, 0xC0A80101), qe.ev.dst_ip);
    try std.testing.expectEqual(@as(u16, 1234), qe.ev.src_port);
    try std.testing.expectEqual(@as(u16, 80), qe.ev.dst_port);
    try std.testing.expectEqual(@as(u8, 0x02), qe.tcp_flags);
    try std.testing.expect(!qe.capture_is_ethernet);
    try std.testing.expectEqual(@as(u16, 44), qe.payload_len);
    try std.testing.expectEqualSlices(u8, &frame, qe.payload[0..44]);
}

test "packetCallbackWithDlt parses Npcap loopback IPv6 and BSD loop family order" {
    var frame = [_]u8{0} ** 64;
    frame[3] = 24; // DLT_LOOP AF_INET6 in network byte order
    frame[4] = 0x60;
    frame[8] = 0;
    frame[9] = 20; // IPv6 payload length
    frame[10] = 6;
    frame[12] = 0x20;
    frame[13] = 0x01;
    frame[14] = 0x0D;
    frame[15] = 0xB8;
    frame[28] = 0xFE;
    frame[29] = 0x80;
    frame[44] = 0x1F;
    frame[45] = 0x90;
    frame[46] = 0;
    frame[47] = 80;
    frame[57] = 0x12; // TCP ACK + SYN
    const hdr = npcap.pcap_pkthdr{ .ts_sec = 1700000000, .ts_usec = 0, .caplen = 64, .len = 64 };

    packetCallbackWithDlt(undefined, &hdr, &frame, npcap.DLT_LOOP);
    const qe = queue.popEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 6), qe.ev.protocol);
    try std.testing.expectEqual(@as(u32, 0x20010DB8), qe.ev.src_ip);
    try std.testing.expectEqual(@as(u32, 0xFE800000), qe.ev.dst_ip);
    try std.testing.expectEqual(@as(u16, 8080), qe.ev.src_port);
    try std.testing.expectEqual(@as(u16, 80), qe.ev.dst_port);
    try std.testing.expectEqual(@as(u8, 0x12), qe.tcp_flags);
    try std.testing.expect(!qe.capture_is_ethernet);
    const src6 = qe.src_ipv6 orelse return error.TestUnexpectedResult;
    const dst6 = qe.dst_ipv6 orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, frame[12..28], &src6);
    try std.testing.expectEqualSlices(u8, frame[28..44], &dst6);

    frame[0] = 23; // Windows AF_INET6 in DLT_NULL host byte order
    frame[1] = 0;
    frame[2] = 0;
    frame[3] = 0;
    packetCallbackWithDlt(undefined, &hdr, &frame, npcap.DLT_NULL);
    const null_qe = queue.popEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 0x20010DB8), null_qe.ev.src_ip);
    try std.testing.expect(null_qe.src_ipv6 != null and null_qe.dst_ipv6 != null);
}

test "packetCallbackWithDlt rejects unsupported families and malformed IP lengths" {
    const hdr = npcap.pcap_pkthdr{ .ts_sec = 1, .ts_usec = 0, .caplen = 24, .len = 24 };
    var unsupported_family = [_]u8{0} ** 24;
    unsupported_family[0] = 18;
    packetCallbackWithDlt(undefined, &hdr, &unsupported_family, npcap.DLT_NULL);
    try std.testing.expect(queue.popEvent() == null);

    var malformed_ipv4 = [_]u8{0} ** 24;
    malformed_ipv4[0] = 2;
    malformed_ipv4[4] = 0x45;
    malformed_ipv4[6] = 0;
    malformed_ipv4[7] = 19; // Less than the IPv4 header length
    packetCallbackWithDlt(undefined, &hdr, &malformed_ipv4, npcap.DLT_NULL);
    try std.testing.expect(queue.popEvent() == null);

    packetCallbackWithDlt(undefined, &hdr, &malformed_ipv4, 999);
    try std.testing.expect(queue.popEvent() == null);
}

test "packetCallbackWithDlt does not treat non-initial IPv4 fragment bytes as ports" {
    var frame = [_]u8{0} ** 44;
    frame[0] = 2;
    frame[4] = 0x45;
    frame[6] = 0;
    frame[7] = 40;
    frame[10] = 0;
    frame[11] = 1; // non-zero fragment offset
    frame[13] = 6;
    frame[24] = 0x04;
    frame[25] = 0xD2;
    frame[26] = 0;
    frame[27] = 80;
    frame[37] = 0x02;
    const hdr = npcap.pcap_pkthdr{ .ts_sec = 1, .ts_usec = 0, .caplen = 44, .len = 44 };

    packetCallbackWithDlt(undefined, &hdr, &frame, npcap.DLT_NULL);
    const qe = queue.popEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 0), qe.ev.src_port);
    try std.testing.expectEqual(@as(u16, 0), qe.ev.dst_port);
    try std.testing.expectEqual(@as(u8, 0), qe.tcp_flags);
}

/// Npcap capture thread — runs NpcapAdapter and pushes packets into pipeline.
pub fn captureThread() void {
    diag.info("capture thread starting", .{});
    const cfg = npcap.CaptureConfig{
        .device = .{0} ** 256, // default device
        .snaplen = 65535,
        .promiscuous = true,
        .read_timeout_ms = 100,
    };
    var adapter = npcap.NpcapAdapter.open(cfg) catch |err| {
        diag.warn("Npcap open failed: {} — capture disabled", .{err});
        return;
    };
    defer adapter.close();
    if (!isSupportedDlt(adapter.datalink)) {
        diag.err("Npcap selected unsupported datalink={d} on {s} -- direct capture disabled", .{
            adapter.datalink, std.mem.sliceTo(&adapter.device, 0),
        });
        return;
    }

    adapter.running.store(true, .release);
    diag.info("Npcap capture loop starting: interface={s} datalink={d}", .{
        std.mem.sliceTo(&adapter.device, 0), adapter.datalink,
    });
    while (adapter.running.load(.acquire) and !state.g_stop_requested.load(.acquire)) {
        // EVT-216: pcap_next_ex publishes pointers; read through them.
        // The old one-indirection-short declaration left caplen/len
        // unwritten (0xAA safety fill >= 1500) and padded every window.
        var hdr_ptr: ?*const npcap.pcap_pkthdr = null;
        var data_ptr: ?[*]const u8 = null;
        const rc = npcap.pcap_next_ex(adapter.handle.?, &hdr_ptr, &data_ptr);
        if (rc == 0) continue;
        if (rc < 0) {
            diag.err("pcap_next_ex error: {}", .{rc});
            break;
        }
        const hdr = hdr_ptr orelse {
            adapter.packets_dropped += 1;
            continue;
        };
        const data = data_ptr orelse {
            adapter.packets_dropped += 1;
            continue;
        };
        const slice = data[0..hdr.caplen];
        adapter.packets_captured += 1;
        diag.metrics.packets_captured.inc();
        packetCallbackWithDlt(undefined, hdr, slice, adapter.datalink);
    }
    diag.info("capture thread stopped: captured={}, dropped={}", .{
        adapter.packets_captured, adapter.packets_dropped,
    });
}

test "packetCallback parses IPv4/TCP frame (BYTE-ORDER-096)" {
    // Ethernet(14) + IPv4(20, ihl=5, proto=TCP) + ports. Addresses are
    // non-palindromic so a byte-order regression cannot hide: 10.0.0.5
    // must decode to BE-network-integer 0x0A000005 -- the Go nose
    // convention (binary.BigEndian.Uint32) and the shared projector's
    // assumption. EVT-201 fixed the old LE memory-layout values here
    // (0x0500000A), which rendered dotted IPs byte-reversed downstream.
    var frame = [_]u8{0} ** 40;
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = 0x45;
    frame[16] = 0;
    frame[17] = 26; // IPv4 total length: header + captured TCP prefix
    frame[14 + 9] = 6;
    frame[14 + 12] = 10;
    frame[14 + 15] = 5;
    frame[14 + 16] = 192;
    frame[14 + 17] = 168;
    frame[14 + 18] = 1;
    frame[14 + 19] = 1;
    frame[34] = 0x04;
    frame[35] = 0xD2;
    frame[36] = 0x00;
    frame[37] = 0x50;
    var hdr = npcap.pcap_pkthdr{ .ts_sec = 1700000000, .ts_usec = 123456, .caplen = 40, .len = 40 };
    packetCallback(undefined, &hdr, &frame);
    const qe = queue.popEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(event.EventKind.packet_captured, qe.ev.kind);
    try std.testing.expectEqual(event.EventSource.capture_npcap, qe.ev.source);
    try std.testing.expectEqual(@as(u8, 6), qe.ev.protocol);
    try std.testing.expectEqual(@as(u32, 0x0A000005), qe.ev.src_ip);
    try std.testing.expectEqual(@as(u32, 0xC0A80101), qe.ev.dst_ip);
    try std.testing.expectEqual(@as(u16, 1234), qe.ev.src_port);
    try std.testing.expectEqual(@as(u16, 80), qe.ev.dst_port);
    try std.testing.expectEqual(@as(u64, 1700000000123456000), qe.ev.timestamp_ns);
    try std.testing.expectEqual(@as(u16, 40), qe.payload_len);
    try std.testing.expectEqualSlices(u8, &frame, qe.payload[0..40]);
}

test "packetCallback parses IPv6 frame first-32-bits (BYTE-ORDER-096)" {
    // Ethernet(14, ethertype IPv6) + fixed 40-byte header + ports.
    // Only the first 4 bytes of each 128-bit address are retained.
    var frame = [_]u8{0} ** 58;
    frame[12] = 0x86;
    frame[13] = 0xDD;
    frame[14] = 0x60;
    frame[18] = 0;
    frame[19] = 4; // IPv6 payload length: captured TCP ports
    frame[14 + 6] = 6;
    // src 2001:0db8::/32 prefix in first 4 bytes
    frame[22] = 0x20;
    frame[23] = 0x01;
    frame[24] = 0x0D;
    frame[25] = 0xB8;
    // dst fe80:: prefix in first 4 bytes
    frame[38] = 0xFE;
    frame[39] = 0x80;
    // ports 8080/80 at offset 54
    frame[54] = 0x1F;
    frame[55] = 0x90;
    frame[56] = 0x00;
    frame[57] = 0x50;
    var hdr = npcap.pcap_pkthdr{ .ts_sec = 1700000000, .ts_usec = 0, .caplen = 58, .len = 58 };
    packetCallback(undefined, &hdr, &frame);
    const qe = queue.popEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 0x20010DB8), qe.ev.src_ip);
    try std.testing.expectEqual(@as(u32, 0xFE800000), qe.ev.dst_ip);
    try std.testing.expectEqual(@as(u16, 8080), qe.ev.src_port);
    try std.testing.expectEqual(@as(u16, 80), qe.ev.dst_port);
}

test "packetCallback drops non-IP and runt frames without enqueue" {
    // Relies on suite convention: every test pops exactly what it pushes,
    // so the global queue is empty here; a null pop proves nothing was
    // enqueued (not merely consumed).
    var arp = [_]u8{0} ** 14;
    arp[12] = 0x08;
    arp[13] = 0x06;
    var hdr = npcap.pcap_pkthdr{ .ts_sec = 1, .ts_usec = 0, .caplen = 14, .len = 14 };
    packetCallback(undefined, &hdr, &arp);
    try std.testing.expect(queue.popEvent() == null);
    var runt = [_]u8{0} ** 5;
    hdr.caplen = 5;
    hdr.len = 5;
    packetCallback(undefined, &hdr, &runt);
    try std.testing.expect(queue.popEvent() == null);
}
