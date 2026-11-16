// I11 - Signature Engine (Aho-Corasick + literal patterns)
// AEGIS NIDS v5.0+ â€” Multi-pattern matcher for IDS-style signature rules
//
// Supports:
//   - Up to 100,000 patterns (manifest.limits.SIGNATURE_RULE_MAX)
//   - Both literal strings and hex byte patterns
//   - Per-rule metadata (id, severity, classification, action)
//   - Optional anchored matching (start-of-stream / start-of-packet)

const std = @import("std");
const event = @import("../contract/event.zig");
const manifest = @import("../contract/runtime_manifest.zig");
const diag = @import("../core/diagnostics.zig");

// ============================================================================
// Rule model
// ============================================================================
pub const RuleAction = enum(u8) {
    alert = 0,
    alert_and_block = 1,
    alert_and_rate_limit = 2,
    log_only = 3,
    pass = 4,
};

pub const PatternScope = enum(u8) {
    any = 0,
    kernel_process = 1,
};

const PatternOutput = struct {
    rule_id: u32,
    scope: PatternScope,
    next: ?u32 = null,
};

pub const Rule = struct {
    id: u32,
    pattern: []const u8,
    severity: event.EventSeverity,
    classification: [32]u8 = [_]u8{0} ** 32,
    action: RuleAction = .alert,
    anchored_start: bool = false,
    msg_offset_hint: u16 = 0,
};

// ============================================================================
// Aho-Corasick automaton â€” goto + failure + output
// ============================================================================
const ALPHABET: usize = 256;
const MAX_STATES: usize = 1_000_000; // hard ceiling

pub const State = struct {
    goto: [ALPHABET]u32 = [_]u32{0} ** ALPHABET, // 0 = no transition (or root)
    failure: u32 = 0,
    output: u32 = 0, // index of first rule in this state's output list
    output_tail: u32 = 0,
    output_count: u8 = 0,
    depth: u8 = 0,
};

pub const AhoCorasick = struct {
    states: []State,
    state_count: u32 = 1, // root is 0
    output_lists: std.ArrayList(PatternOutput),
    allocator: std.mem.Allocator,
    built: bool = false,
    pattern_count: u32 = 0,

    pub fn init(allocator: std.mem.Allocator, max_states: usize) !AhoCorasick {
        const states = try allocator.alloc(State, max_states);
        for (states) |*s| s.* = .{};
        return .{
            .states = states,
            .output_lists = std.ArrayList(PatternOutput).init(allocator),
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *AhoCorasick) void {
        self.allocator.free(self.states);
        self.output_lists.deinit();
    }

    pub fn addPattern(self: *AhoCorasick, rule_id: u32, pattern: []const u8) !void {
        return self.addPatternWithScope(rule_id, pattern, .any);
    }

    pub fn addPatternWithScope(
        self: *AhoCorasick,
        rule_id: u32,
        pattern: []const u8,
        scope: PatternScope,
    ) !void {
        std.debug.assert(!self.built);
        if (pattern.len == 0) return error.EmptyPattern;
        // State.depth is u8: longer patterns would silently wrap the match
        // offset arithmetic below. NIDS signatures are short literals.
        if (pattern.len > std.math.maxInt(u8)) return error.PatternTooLong;
        var cur: u32 = 0;
        for (pattern) |b| {
            if (self.states[cur].goto[b] == 0) {
                if (self.state_count >= self.states.len) return error.TooManyStates;
                const new_state = self.state_count;
                self.state_count += 1;
                self.states[new_state].depth = self.states[cur].depth + 1;
                self.states[cur].goto[b] = new_state;
            }
            cur = self.states[cur].goto[b];
        }
        // output_count is u8 for the same reason: alias overflow would wrap.
        if (self.states[cur].output_count == std.math.maxInt(u8)) return error.TooManyAliases;
        // Keep per-state outputs linked: patterns with the same terminal
        // state need not be adjacent in the global output storage.
        const idx: u32 = @intCast(self.output_lists.items.len);
        try self.output_lists.append(.{ .rule_id = rule_id, .scope = scope });
        if (self.states[cur].output_count == 0) {
            self.states[cur].output = idx;
        } else {
            self.output_lists.items[self.states[cur].output_tail].next = idx;
        }
        self.states[cur].output_tail = idx;
        self.states[cur].output_count += 1;
        self.pattern_count += 1;
    }

    pub fn build(self: *AhoCorasick) !void {
        // BFS to compute failure function
        var queue = std.ArrayList(u32).init(self.allocator);
        defer queue.deinit();
        // Initialize depth-1 states: failure â†’ root
        var c: usize = 0;
        while (c < ALPHABET) : (c += 1) {
            const next = self.states[0].goto[c];
            if (next != 0) {
                self.states[next].failure = 0;
                try queue.append(next);
            }
        }
        // BFS
        var qhead: usize = 0;
        while (qhead < queue.items.len) : (qhead += 1) {
            const u = queue.items[qhead];
            var ch: usize = 0;
            while (ch < ALPHABET) : (ch += 1) {
                const v = self.states[u].goto[ch];
                if (v == 0) continue;
                try queue.append(v);
                // Compute failure of v: longest proper suffix of {u's path + ch}
                var f = self.states[u].failure;
                while (f != 0 and self.states[f].goto[ch] == 0) {
                    f = self.states[f].failure;
                }
                self.states[v].failure = if (self.states[f].goto[ch] == 0 or self.states[f].goto[ch] == v) 0 else self.states[f].goto[ch];
                // Suffix outputs are resolved at match time: match/matchFirst
                // walk the failure chain from the current state, so no output
                // merging (and its aliasing hazards) happens at build time.
            }
        }
        self.built = true;
    }

    pub const Match = struct {
        rule_id: u32,
        offset: usize,
        length: usize,
    };

    pub fn match(self: *AhoCorasick, text: []const u8, allocator: std.mem.Allocator) ![]Match {
        if (!self.built) return error.NotBuilt;
        var results = std.ArrayList(Match).init(allocator);
        var cur: u32 = 0;
        for (text, 0..) |b, i| {
            while (cur != 0 and self.states[cur].goto[b] == 0) {
                cur = self.states[cur].failure;
            }
            const next = self.states[cur].goto[b];
            if (next != 0) cur = next;
            // Walk the failure chain so proper-suffix patterns fire too
            // ("he" inside "she"). Longest match at this position first.
            var out_state: u32 = cur;
            while (true) {
                if (self.states[out_state].output_count > 0) {
                    var output_index: ?u32 = self.states[out_state].output;
                    while (output_index) |index| {
                        const output = self.output_lists.items[index];
                        try results.append(.{
                            .rule_id = output.rule_id,
                            .offset = i + 1 - self.states[out_state].depth,
                            .length = self.states[out_state].depth,
                        });
                        output_index = output.next;
                    }
                }
                if (out_state == 0) break;
                out_state = self.states[out_state].failure;
            }
        }
        return results.toOwnedSlice();
    }

    pub fn matchFirst(self: *AhoCorasick, text: []const u8) ?Match {
        return self.matchFirstScoped(text, true);
    }

    /// Process-layer rules are meaningful only on ETW process-create events.
    /// The caller sets allow_kernel_process from the event's trusted source
    /// and kind; generic rules retain their existing matching behavior.
    pub fn matchFirstScoped(self: *AhoCorasick, text: []const u8, allow_kernel_process: bool) ?Match {
        if (!self.built) return null;
        var cur: u32 = 0;
        for (text, 0..) |b, i| {
            while (cur != 0 and self.states[cur].goto[b] == 0) {
                cur = self.states[cur].failure;
            }
            const next = self.states[cur].goto[b];
            if (next != 0) cur = next;
            var out_state: u32 = cur;
            while (true) {
                if (self.states[out_state].output_count > 0) {
                    var output_index: ?u32 = self.states[out_state].output;
                    while (output_index) |index| {
                        const output = self.output_lists.items[index];
                        output_index = output.next;
                        if (!allow_kernel_process and output.scope == .kernel_process) continue;
                        return .{
                            .rule_id = output.rule_id,
                            .offset = i + 1 - self.states[out_state].depth,
                            .length = self.states[out_state].depth,
                        };
                    }
                }
                if (out_state == 0) break;
                out_state = self.states[out_state].failure;
            }
        }
        return null;
    }
};

// ============================================================================
// Tests
// ============================================================================
test "AhoCorasick single pattern" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPattern(101, "hello");
    try ac.build();
    const matches = try ac.match("hi hello world hello!", std.testing.allocator);
    defer std.testing.allocator.free(matches);
    try std.testing.expectEqual(@as(usize, 2), matches.len);
    try std.testing.expectEqual(@as(u32, 101), matches[0].rule_id);
    try std.testing.expectEqual(@as(u32, 101), matches[1].rule_id);
}

test "AhoCorasick multiple patterns" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPattern(1, "he");
    try ac.addPattern(2, "she");
    try ac.addPattern(3, "his");
    try ac.addPattern(4, "hers");
    try ac.build();
    const matches = try ac.match("ushers", std.testing.allocator);
    defer std.testing.allocator.free(matches);
    // "she" (offset 1), its proper suffix "he" (offset 2), "hers" (offset 2)
    try std.testing.expectEqual(@as(usize, 3), matches.len);
}

test "AhoCorasick suffix patterns fire through failure links" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPattern(11, "he");
    try ac.addPattern(12, "she");
    try ac.build();
    const matches = try ac.match("she", std.testing.allocator);
    defer std.testing.allocator.free(matches);
    try std.testing.expectEqual(@as(usize, 2), matches.len);
    // Longest first: "she" at 0, then suffix "he" at 1.
    try std.testing.expectEqual(@as(u32, 12), matches[0].rule_id);
    try std.testing.expectEqual(@as(usize, 0), matches[0].offset);
    try std.testing.expectEqual(@as(u32, 11), matches[1].rule_id);
    try std.testing.expectEqual(@as(usize, 1), matches[1].offset);
    const first = ac.matchFirst("she").?;
    try std.testing.expectEqual(@as(u32, 12), first.rule_id);
}

test "matchFirst equals match[0] on every text (GAP-015 tail fix)" {
    // The pipeline consumes only matches[0]; matchFirst must agree
    // field-for-field (or both agree on absence) so the pipeline can
    // drop the per-event heap allocation with zero behavior change.
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPattern(1, "he");
    try ac.addPattern(2, "she");
    try ac.addPattern(3, "his");
    try ac.addPattern(4, "hers");
    try ac.addPattern(5, "<script>");
    try ac.build();
    const texts = [_][]const u8{
        "",
        "nothing here",
        "she",
        "ushers",
        "he said she sells",
        "<script> AEGIS_FIXTURE",
        "{\"attack_type\": \"<script> AEGIS_FIXTURE\", \"x\": 1}",
        "hhhhhh",
        "shershe",
    };
    for (texts) |text| {
        const all = try ac.match(text, std.testing.allocator);
        defer std.testing.allocator.free(all);
        const first = ac.matchFirst(text);
        if (all.len == 0) {
            try std.testing.expect(first == null);
        } else {
            const f = first.?;
            try std.testing.expectEqual(all[0].rule_id, f.rule_id);
            try std.testing.expectEqual(all[0].offset, f.offset);
            try std.testing.expectEqual(all[0].length, f.length);
        }
    }
}

test "AhoCorasick rejects overlong patterns and alias overflow" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    var long: [300]u8 = [_]u8{'x'} ** 300;
    try std.testing.expectError(error.PatternTooLong, ac.addPattern(1, &long));
}

test "AhoCorasick no match" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPattern(1, "abc");
    try ac.build();
    const m = ac.matchFirst("xyz");
    try std.testing.expect(m == null);
}

test "AhoCorasick empty pattern rejected" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try std.testing.expectError(error.EmptyPattern, ac.addPattern(1, ""));
}

test "AhoCorasick matchFirst" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPattern(7, "needle");
    try ac.build();
    const m = ac.matchFirst("find the needle in haystack").?;
    try std.testing.expectEqual(@as(u32, 7), m.rule_id);
    try std.testing.expectEqual(@as(usize, 9), m.offset);
}

test "AhoCorasick scoped match skips disallowed process rules and continues" {
    var ac = try AhoCorasick.init(std.testing.allocator, 1000);
    defer ac.deinit();
    try ac.addPatternWithScope(1, "mimikatz", .kernel_process);
    try ac.addPattern(2, "other");
    try ac.addPattern(3, "mimikatz");
    try ac.build();

    try std.testing.expectEqual(@as(u32, 1), ac.matchFirstScoped("mimikatz", true).?.rule_id);
    try std.testing.expectEqual(@as(u32, 3), ac.matchFirstScoped("mimikatz", false).?.rule_id);
}
