//! core/log_paths.zig — the daemon's own evidence/alert file location.
//!
//! ROOT-CAUSE-SOAK-FAIL-C01E809-20261130: both writers used *relative* paths
//! ("logs/..."), and the Windows service runs with cwd=C:\Windows\System32.
//! The files therefore landed in C:\Windows\System32\logs\, every append was a
//! FIM write event whose path matched rule R1001 ("System32 Write Attempt"),
//! and each detection wrote two more System32 files. The result was a closed,
//! self-sustaining detection loop: 61.4 M detections in 30.5 h, 99.6 % of the
//! evidence records naming our own two log files, a 66.7 GB alerts.ndjson, and
//! C: at 0 bytes free (soak FAIL 2026-11-30).
//!
//! Owner decision (2026-11-30): hard-code `D:\AEGIS\logs`. Known limitation:
//! on a host without a D: volume both writers fail loudly (alert_file.failed
//! grows, the evidence log stays unavailable) instead of silently falling back
//! to a path a system rule can match.
//!
//! This module is the single source of truth for those paths; tools and docs
//! that read them must agree with these literals.

const std = @import("std");

pub const LOG_DIR = "D:\\AEGIS\\logs";
pub const ALERT_PATH = "D:\\AEGIS\\logs\\alerts.ndjson";
pub const EVIDENCE_PATH = "D:\\AEGIS\\logs\\aegis_core.ndjson";

/// JSON-escaped form of ALERT_PATH for hand-built JSON (metrics.snapshot).
/// Backslashes are a JSON escape introducer, so the raw Windows path cannot be
/// spliced into a `"path":"..."` field verbatim — doing exactly that made
/// metrics.snapshot unparseable when the path became absolute.
pub const ALERT_PATH_JSON = "D:\\\\AEGIS\\\\logs\\\\alerts.ndjson";

/// The path fragment every rotated/own log file shares. Used by the FIM
/// self-write filter, so a rotated file cannot re-enter the loop either.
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

fn endsWithIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (haystack.len < needle.len) return false;
    return startsWithIgnoreCase(haystack[haystack.len - needle.len ..], needle);
}

/// Create the log directory (parents included). Idempotent. Returns false only
/// when the directory cannot be created (e.g. no D: volume); callers must keep
/// counting write failures rather than inventing success.
pub fn ensureDir() bool {
    std.fs.cwd().makePath(LOG_DIR) catch return false;
    return true;
}

/// True when a FIM payload names a file inside the daemon's own producer-owned
/// log directory.
///
/// The whole directory is producer state (alerts, evidence, rotated
/// generations, captured payloads, SIEM spool), so a write anywhere inside it
/// is sensor self-traffic and must not be re-evaluated as host behaviour.
/// Accepts the drive-letter form and the NT device form the kernel may report
/// (`\Device\HarddiskVolumeN\AEGIS\logs\...`), case-insensitively (NTFS).
/// The legacy System32 location is deliberately NOT matched: a write there must
/// still be detected.
pub fn isOwnLogPath(path: []const u8) bool {
    if (path.len == 0) return false;
    return indexOfIgnoreCase(path, OWN_DIR_MARKER) != null;
}

fn indexOfIgnoreCase(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len == 0 or haystack.len < needle.len) return null;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (startsWithIgnoreCase(haystack[i..], needle)) return i;
    }
    return null;
}

// ── E2 tests: path predicates only, no filesystem effect ──────────────────
const testing = std.testing;

test "log paths are absolute and outside the Windows system tree" {
    try testing.expect(std.fs.path.isAbsolute(LOG_DIR));
    try testing.expect(std.fs.path.isAbsolute(ALERT_PATH));
    try testing.expect(std.fs.path.isAbsolute(EVIDENCE_PATH));
    // The loop existed because the path matched R1001; the new one must not.
    try testing.expect(indexOfIgnoreCase(ALERT_PATH, "\\windows\\system32") == null);
    try testing.expect(indexOfIgnoreCase(EVIDENCE_PATH, "\\windows\\system32") == null);
}

test "ALERT_PATH_JSON escapes every backslash of ALERT_PATH" {
    var buf: [256]u8 = undefined;
    var n: usize = 0;
    for (ALERT_PATH) |c| {
        if (c == '\\') {
            buf[n] = '\\';
            n += 1;
        }
        buf[n] = c;
        n += 1;
    }
    try testing.expectEqualStrings(ALERT_PATH_JSON, buf[0..n]);
}

test "isOwnLogPath matches both writers in drive and device form" {
    try testing.expect(isOwnLogPath(ALERT_PATH));
    try testing.expect(isOwnLogPath(EVIDENCE_PATH));
    try testing.expect(isOwnLogPath("d:\\aegis\\logs\\alerts.ndjson"));
    try testing.expect(isOwnLogPath("\\Device\\HarddiskVolume4\\AEGIS\\logs\\alerts.ndjson"));
    try testing.expect(isOwnLogPath("\\Device\\HarddiskVolume4\\AEGIS\\logs\\aegis_core.2.ndjson"));
    try testing.expect(isOwnLogPath("D:\\AEGIS\\logs\\alerts.ndjson.3"));
    // Producer-owned siblings (payload captures, SIEM spool) share the dir.
    try testing.expect(isOwnLogPath("D:\\AEGIS\\logs\\payloads\\0011223344556677.bin"));
    try testing.expect(isOwnLogPath("D:\\AEGIS\\logs\\siem_forward.json.spool"));
}

test "isOwnLogPath does not hide the legacy System32 location or lookalikes" {
    try testing.expect(!isOwnLogPath("C:\\Windows\\System32\\logs\\alerts.ndjson"));
    try testing.expect(!isOwnLogPath("C:\\Windows\\System32\\logs\\aegis_core.ndjson"));
    try testing.expect(!isOwnLogPath("D:\\AEGIS\\logs2\\alerts.ndjson"));
    try testing.expect(!isOwnLogPath("D:\\AEGIS\\other\\alerts.ndjson"));
    try testing.expect(!isOwnLogPath(""));
}
