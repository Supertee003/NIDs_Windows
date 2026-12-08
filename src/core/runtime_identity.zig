//! Runtime instance namespace for persistent event projections.
//!
//! This identifier distinguishes per-process event sequences across daemon
//! restarts. It is a correlation key, not an authentication credential.

const std = @import("std");

var g_runtime_id: [16]u8 = [_]u8{0} ** 16;
var g_initialized = std.atomic.Value(bool).init(false);
var g_init_mutex: std.Thread.Mutex = .{};

/// Initialize once before worker startup. Lazy initialization keeps isolated
/// component tests safe while the daemon calls this explicitly at startup.
pub fn initialize() void {
    if (g_initialized.load(.acquire)) return;
    g_init_mutex.lock();
    defer g_init_mutex.unlock();
    if (g_initialized.load(.monotonic)) return;
    std.crypto.random.bytes(&g_runtime_id);
    g_initialized.store(true, .release);
}

pub fn current() [16]u8 {
    initialize();
    return g_runtime_id;
}

/// Write a stable 32-character lowercase hexadecimal representation.
pub fn formatHex(id: [16]u8, output: *[32]u8) []const u8 {
    const digits = "0123456789abcdef";
    for (id, 0..) |byte, index| {
        output[index * 2] = digits[byte >> 4];
        output[index * 2 + 1] = digits[byte & 0x0f];
    }
    return output;
}

test "runtime identity has stable lowercase hex form" {
    const id = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0xff };
    var output: [32]u8 = undefined;
    try std.testing.expectEqualStrings("000102030405060708090a0b0c0d0eff", formatHex(id, &output));
}

test "runtime identity initializes once and is nonzero" {
    initialize();
    const first = current();
    initialize();
    const second = current();
    try std.testing.expectEqualSlices(u8, &first, &second);
    var nonzero = false;
    for (first) |byte| nonzero = nonzero or byte != 0;
    try std.testing.expect(nonzero);
}
