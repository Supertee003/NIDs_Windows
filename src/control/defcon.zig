//! control/defcon.zig — FE-DEF-095a: the daemon is the DEFCON authority.
//!
//! Four surfaces used to compute DEFCON independently (CLI bridge/file
//! fallback, desktop file tail, web evidence feed, mouth log tail) with
//! two different label vocabularies — and every file-tailed ladder shows
//! SAFE when the evidence log is absent while the daemon holds open
//! incidents. This module is the single ladder. Inputs are daemon-owned
//! atomic counters (never file contents):
//!
//!   total     = g_pipeline_detections  (matched detections)
//!   critical  = g_critical_detections  (matched, final severity
//!               critical/emergency incl. incident escalation)
//!   confirmed = g_confirmed_blocks |+ g_confirmed_quarantines
//!               (receipt-verified host effects only — QUAR-RCPT-112 widens
//!               the input from blocks-only; ladder thresholds unchanged)
//!
//! F10 (lab-only rungs): `confirmed` is incremented only by
//! ActionDispatcher.dispatchWithReceipt, reached solely through the lab
//! prevention gate (`build.zig:21-25`, default false; `runtime_manifest.json`
//! says no production receipt can be minted). Therefore in production the
//! reachable ladder is: MAXIMUM only via critical >= 10, SEVERE via
//! critical >= 5, HIGH via total >= 5 or critical >= 1, ELEVATED via
//! total >= 1. The `confirmed >= 5` / `confirmed >= 3` rungs are retained
//! for the lab gate and are NOT production-reachable; no host effect is claimed.
//!
//! DEFCON-SEVERITY-001: the ladder is severity-weighted, never
//! volume-weighted. The original consensus escalated at five matched
//! detections of ANY severity, so a quiet host whose routine registry/file
//! rules fire now and then sat at HIGH indefinitely — an operator reading
//! "DEFCON 3" on a host with no attack at all. Volume is not threat: only
//! the final matched severity counts, and informational/low detections are
//! not an input to the ladder at all. Inputs are the daemon-owned counters
//! `g_critical_detections`, `g_high_detections`, `g_medium_detections`
//! (alert/error map to high, warning/notice to medium — the same vocabulary
//! as brainSeverity) plus receipt-verified host effects.
//!
//! Labels keep the MAXIMUM/SEVERE/HIGH/ELEVATED/SAFE vocabulary the three
//! surfaces share. The CLI bridge fallback's COCKED PISTOL labels are
//! diagnostic-only and are NOT part of this contract.

const std = @import("std");

pub const Label = enum(u8) {
    maximum = 1,
    severe = 2,
    high = 3,
    elevated = 4,
    safe = 5,

    pub fn toString(self: Label) []const u8 {
        return switch (self) {
            .maximum => "MAXIMUM",
            .severe => "SEVERE",
            .high => "HIGH",
            .elevated => "ELEVATED",
            .safe => "SAFE",
        };
    }
};

/// Single DEFCON ladder. Pure: same inputs always give the same level.
/// F10: confirmed-based rungs are lab-only (see module header); production
/// escalation uses the severity counters only.
pub fn level(critical: u64, high: u64, medium: u64, confirmed: u64) u8 {
    if (critical >= 10 or confirmed >= 5) return 1;
    if (critical >= 5 or high >= 25 or confirmed >= 3) return 2;
    if (critical >= 1 or high >= 5 or medium >= 25) return 3;
    if (high >= 1 or medium >= 1) return 4;
    return 5;
}

pub fn labelFor(lvl: u8) []const u8 {
    return switch (lvl) {
        1 => Label.maximum.toString(),
        2 => Label.severe.toString(),
        3 => Label.high.toString(),
        4 => Label.elevated.toString(),
        else => Label.safe.toString(),
    };
}

test "DEFCON-SEVERITY-001: severities escalate, volume alone cannot" {
    // L1: mass critical detections or mass confirmed host effects.
    try std.testing.expectEqual(@as(u8, 1), level(10, 0, 0, 0));
    try std.testing.expectEqual(@as(u8, 1), level(0, 0, 0, 5));
    // L2: severe band.
    try std.testing.expectEqual(@as(u8, 2), level(5, 0, 0, 0));
    try std.testing.expectEqual(@as(u8, 2), level(0, 25, 0, 0));
    try std.testing.expectEqual(@as(u8, 2), level(0, 0, 0, 3));
    // L3: one critical, a high cluster, or a medium flood.
    try std.testing.expectEqual(@as(u8, 3), level(1, 0, 0, 0));
    try std.testing.expectEqual(@as(u8, 3), level(0, 5, 0, 0));
    try std.testing.expectEqual(@as(u8, 3), level(0, 0, 25, 0));
    // L4: high or medium evidence only.
    try std.testing.expectEqual(@as(u8, 4), level(0, 1, 0, 0));
    try std.testing.expectEqual(@as(u8, 4), level(0, 0, 5, 0));
    // Quiet host.
    try std.testing.expectEqual(@as(u8, 5), level(0, 0, 0, 0));
}

test "DEFCON-SEVERITY-001: near-threshold inputs stay down" {
    // 24 high detections is still below the SEVERE rung (25) but above the
    // HIGH rung (5).
    try std.testing.expectEqual(@as(u8, 3), level(0, 24, 0, 0));
    // Two confirmed effects are still under the SEVERE rung (3).
    try std.testing.expectEqual(@as(u8, 3), level(0, 24, 0, 2));
    try std.testing.expectEqual(@as(u8, 2), level(0, 24, 0, 3));
    // 4 high + 24 medium is under every rung above ELEVATED.
    try std.testing.expectEqual(@as(u8, 4), level(0, 4, 24, 0));
    try std.testing.expectEqual(@as(u8, 4), level(0, 0, 4, 0));
    // 2 confirmed blocks with zero detections is incoherent input (blocks
    // come from detections); the ladder refuses to escalate on a
    // below-threshold confirmed count alone.
    try std.testing.expectEqual(@as(u8, 5), level(0, 0, 0, 2));
}

test "DEFCON-SEVERITY-001: informational volume never reaches the ladder" {
    // The regression this pins: a quiet host accumulated hundreds of INFO
    // rule matches (routine registry/file changes) and the old volume rung
    // (total >= 5) displayed DEFCON 3 with zero attacks. Informational and
    // low detections are not inputs, so any combination of them is SAFE.
    try std.testing.expectEqual(@as(u8, 5), level(0, 0, 0, 0));
    // One medium detection is ELEVATED, never SAFE and never HIGH.
    try std.testing.expectEqual(@as(u8, 4), level(0, 0, 1, 0));
}

test "FE-DEF-095a: labels use the shared MAXIMUM vocabulary" {
    try std.testing.expectEqualStrings("MAXIMUM", labelFor(1));
    try std.testing.expectEqualStrings("SEVERE", labelFor(2));
    try std.testing.expectEqualStrings("HIGH", labelFor(3));
    try std.testing.expectEqualStrings("ELEVATED", labelFor(4));
    try std.testing.expectEqualStrings("SAFE", labelFor(5));
    try std.testing.expectEqualStrings("SAFE", labelFor(99));
}
