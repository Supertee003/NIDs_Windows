//! core/log_paths.zig — where the daemon's own evidence files live.
//!
//! ROOT-CAUSE-SOAK-FAIL-C01E809-20261130: the writer used a *relative* path
//! ("logs\aegis_core.ndjson"), and the Windows service runs with
//! cwd=C:\Windows\System32. Every forensic append therefore landed in
//! C:\Windows\System32\logs\, the write matched rule R1001 ("System32 Write
//! Attempt"), the detection wrote more evidence into the same tree, and the
//! result was a self-sustaining detection loop (61.4 M detections in 30.5 h,
//! 66.7 GB of alerts on the previous line, C: at 0 bytes free).
//!
//! Owner decision (2026-11-30): hard-code `D:\AEGIS\logs`. Known limitation:
//! on a host without a D: volume the writer fails loudly (the logger stays
//! unavailable and the failure is logged) instead of silently falling back to a
//! path a system rule can match.
//!
//! This module is the single source of truth for those paths. Ported to the
//! codex/o2-etw-context line on 2026-12-05 because that line still carried the
//! relative path and was writing 46 MB into System32 again.

const std = @import("std");

pub const LOG_DIR = "D:\\AEGIS\\logs";
pub const EVIDENCE_PATH = "D:\\AEGIS\\logs\\aegis_core.ndjson";
/// Reserved for the alert writer; this line has none, but the directory-level
/// self-write predicate below must stay honest about what the daemon owns.
pub const ALERT_PATH = "D:\\AEGIS\\logs\\alerts.ndjson";

/// The path fragment every own log file (current or rotated) shares. Used by
/// the FIM self-write filter, so a rotated file cannot re-enter the loop either.
const OWN_DIR_MARKER = "\\aegis\\logs\\";

fn asciiLower(c: u8) u8 {
    return if (c >= 'A' and c <= 'Z') c + ('a' - 'A') else c;
}

fn startsWithIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (haystack.len < needle.len) return false;
    for (needle, 0..) |n, i| {
        if (asciiLower(haystack[i]) != asciiLower(n)) return false;
    }
    return true;
}

fn indexOfIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len == 0 or haystack.len < needle.len) return null;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (startsWithIgnoreCase(haystack[i..], needle)) return i;
    }
    return null;
}

/// Create the log directory (parents included). Idempotent. Returns false only
/// when the directory cannot be created (e.g. no D: volume); callers must keep
/// reporting the failure rather than inventing success.
pub fn ensureDir() bool {
    std.fs.cwd().makePath(LOG_DIR) catch return false;
    return true;
}

/// True when a FIM payload names a file inside the daemon's own producer-owned
/// log directory.
///
/// The whole directory is producer state (evidence, rotated generations,
/// payload captures, SIEM spool), so a write anywhere inside it is sensor
/// self-traffic and must not be re-evaluated as host behaviour. Accepts the
/// drive-letter form and the NT device form the kernel may report
/// (`\Device\HarddiskVolumeN\AEGIS\logs\...`), case-insensitively (NTFS).
/// The legacy System32 location is deliberately NOT matched: a write there must
/// still be detected.
pub fn isOwnLogPath(path: []const u8) bool {
    if (path.len == 0) return false;
    return indexOfIgnoreCase(path, OWN_DIR_MARKER) != null;
}

// ── E2 tests: path predicates only, no filesystem effect ──────────────────
const testing = std.testing;

test "log paths are absolute and outside the Windows system tree" {
    try testing.expect(std.fs.path.isAbsolute(LOG_DIR));
    try testing.expect(std.fs.path.isAbsolute(EVIDENCE_PATH));
    try testing.expect(std.fs.path.isAbsolute(ALERT_PATH));
    // The loop existed because the path matched R1001; the new one must not.
    try testing.expect(indexOfIgnoreCase(EVIDENCE_PATH, "\\windows\\system32") == null);
    try testing.expect(indexOfIgnoreCase(ALERT_PATH, "\\windows\\system32") == null);
}

test "isOwnLogPath matches the writer in drive and device form" {
    try testing.expect(isOwnLogPath(EVIDENCE_PATH));
    try testing.expect(isOwnLogPath(ALERT_PATH));
    try testing.expect(isOwnLogPath("d:\\aegis\\logs\\aegis_core.ndjson"));
    try testing.expect(isOwnLogPath("\\Device\\HarddiskVolume4\\AEGIS\\logs\\aegis_core.2.ndjson"));
    try testing.expect(isOwnLogPath("D:\\AEGIS\\logs\\aegis_core.ndjson.3"));
    // Producer-owned siblings (payload captures, SIEM spool) share the dir.
    try testing.expect(isOwnLogPath("D:\\AEGIS\\logs\\payloads\\0011223344556677.bin"));
    try testing.expect(isOwnLogPath("D:\\AEGIS\\logs\\siem_forward.json.spool"));
}

test "isOwnLogPath does not hide the legacy System32 location or lookalikes" {
    try testing.expect(!isOwnLogPath("C:\\Windows\\System32\\logs\\aegis_core.ndjson"));
    try testing.expect(!isOwnLogPath("C:\\Windows\\System32\\logs\\alerts.ndjson"));
    try testing.expect(!isOwnLogPath("D:\\AEGIS\\logs2\\aegis_core.ndjson"));
    try testing.expect(!isOwnLogPath("D:\\AEGIS\\other\\aegis_core.ndjson"));
    try testing.expect(!isOwnLogPath(""));
}
