// Fuzz entry point — basic Aho-Corasick + decoder fuzzers
const std = @import("std");
const sig = @import("../detection/signature_engine.zig");
const decoder = @import("../capture/packet_decoder.zig");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    // FUZZ-LEAK-147: a fuzzer that silently leaks hides allocator bugs;
    // fail the run when deinit reports anything but clean.
    defer {
        if (gpa.deinit() == .leak) {
            std.debug.print("fuzz: LEAK detected\n", .{});
            std.process.exit(1);
        }
    }
    const alloc = gpa.allocator();

    // S10: optional argv seed/iterations for bounded multi-seed campaigns.
    // Defaults preserve the historical fixed run exactly (0xDEADBEEF, 1000).
    const args = try std.process.argsAlloc(alloc);
    defer std.process.argsFree(alloc, args);
    var seed: u64 = 0xDEADBEEF;
    var iterations: usize = 1000;
    if (args.len > 1) {
        seed = std.fmt.parseInt(u64, args[1], 0) catch {
            std.debug.print("fuzz: invalid seed '{s}' (want decimal or 0x hex)\n", .{args[1]});
            std.process.exit(2);
        };
    }
    if (args.len > 2) {
        iterations = std.fmt.parseInt(usize, args[2], 10) catch {
            std.debug.print("fuzz: invalid iterations '{s}' (want decimal)\n", .{args[2]});
            std.process.exit(2);
        };
    }

    // Build a small AC with a few patterns
    var ac = try sig.AhoCorasick.init(alloc, 10000);
    defer ac.deinit();
    try ac.addPattern(1, "evil");
    try ac.addPattern(2, "malware");
    try ac.addPattern(3, "exploit");
    try ac.build();

    // Generate random inputs and feed through
    var prng = std.Random.DefaultPrng.init(seed);
    var total_matches: usize = 0;
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        const len = prng.random().uintLessThan(usize, 1024) + 1;
        const buf = try alloc.alloc(u8, len);
        defer alloc.free(buf);
        prng.random().bytes(buf);
        const matches = try ac.match(buf, alloc);
        defer alloc.free(matches);
        total_matches += matches.len;
        // Also feed to decoder
        _ = decoder.decode(buf);
    }
    std.debug.print("fuzz: seed=0x{x} iterations={d} total_matches={d} leak_check=armed\n", .{ seed, iterations, total_matches });
}
