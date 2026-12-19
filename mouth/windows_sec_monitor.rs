// =====================================================================
// windows_sec_monitor.rs — AEGIS MOUTH (Rust) v3.0
// =====================================================================
//  DEFCON Security Enforcer — "ยามรักษาความปลอดภัย + กระบอกเสียง"
//  หน้าที่: ประกาศ DEFCON + บังคับใช้ + แจ้งเตือน + แสดง Mitigation
//
//  v3.0 redesign over v2.0:
//    1. DEFCON-aware border: สีขอบเปลี่ยนตามระดับภัยคุกคาม
//    2. Active Mitigations panel: แสดง IP ที่ถูกบล็อก/Process ที่ถูก Terminate
//    3. Enhanced Alert Feed: [Time] [Severity] [Source] → [Action Taken]
//    4. DEFCON เป็น focal point: แถบใหญ่ตรงกลาง + สีสะท้อนระดับ
//    5. ถอด System Metrics ออก (ย้ายไป NOSE แทน)
//
//  Compile:  rustc -O mouth/windows_sec_monitor.rs -o dist/windows_sec_monitor.exe
//  Run:      dist\windows_sec_monitor.exe --log logs\anomalous.json --refresh 1000
// =====================================================================

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::thread;

// G35: Health-check named pipe server (Gate-A conformance).
// Spawns a detached thread that listens on `\\.\pipe\aegis-mouth-health`
// for {"op":"HEALTH"} probes and returns a JSON response matching
// RUNTIME_CONTRACT.md §4.1.
#[cfg(windows)]
mod health_pipe {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    // Windows API constants
    const PIPE_ACCESS_DUPLEX: u32 = 0x00000003;
    const PIPE_TYPE_MESSAGE: u32 = 0x00000004;
    const PIPE_READMODE_MESSAGE: u32 = 0x00000002;
    const PIPE_WAIT: u32 = 0x00000000;
    // Single health-probe client at a time: one instance is enough and
    // bounds kernel handle/buffer commitment. (Default DACL is kept
    // deliberately — an explicit SDDL would only widen it here; the
    // null descriptor argument means default security, not a null DACL.)
    const PIPE_MAX_INSTANCES: u32 = 1;
    const ERROR_PIPE_CONNECTED: u32 = 0x217;
    const ERROR_IO_PENDING: u32 = 0x3E5;
    const FILE_FLAG_OVERLAPPED: u32 = 0x40000000;
    const WAIT_TIMEOUT: u32 = 0x102;
    const WAIT_OBJECT_0: u32 = 0;

    #[repr(C)]
    #[derive(Default)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut std::ffi::c_void,
    }

    extern "system" {
        fn CreateNamedPipeA(
            name: *const u8,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buf_size: u32,
            in_buf_size: u32,
            default_timeout: u32,
            security: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn ConnectNamedPipe(
            handle: *mut std::ffi::c_void,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetLastError() -> u32;
        fn ReadFile(
            handle: *mut std::ffi::c_void,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            handle: *mut std::ffi::c_void,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn FlushFileBuffers(handle: *mut std::ffi::c_void) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        fn GetTickCount64() -> u64;
        fn GetCurrentProcessId() -> u32;
        fn CreateEventW(
            attrs: *mut std::ffi::c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
        fn CancelIoEx(
            handle: *mut std::ffi::c_void,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            handle: *mut std::ffi::c_void,
            overlapped: *mut Overlapped,
            bytes: *mut u32,
            wait: i32,
        ) -> i32;
    }

    pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);
    pub static IN_EVENTS: AtomicU64 = AtomicU64::new(0);
    pub static OUT_EVENTS: AtomicU64 = AtomicU64::new(0);
    pub static ERRORS: AtomicU64 = AtomicU64::new(0);
    pub static DROPPED: AtomicU64 = AtomicU64::new(0);
    pub static LAST_EVENT_TICK: AtomicU64 = AtomicU64::new(0);
    pub static START_TICK: std::sync::Once = std::sync::Once::new();
    pub static mut START_INSTANT: Option<Instant> = None;

    /// DEADCODE-QUARANTINE: counters must move with real work, never sit at
    /// a hardcoded zero (a supervisor could not tell a live tail from a
    /// wedged one). Mouth's event stream is the core NDJSON log it tails
    /// and displays: in_events counts ingested lines and LAST_EVENT_TICK
    /// records the tick of the most recent one, so last_event_ms grows when
    /// the tail loop stops. ERRORS/DROPPED stay 0: the loop has no
    /// error/drop path (non-matching lines are skipped by design, not
    /// dropped).
    pub fn note_log_event() {
        IN_EVENTS.fetch_add(1, Ordering::AcqRel);
        LAST_EVENT_TICK.store(unsafe { GetTickCount64() }, Ordering::Release);
    }

    /// One health probe answered (response flushed) — mouth's only egress.
    pub fn note_response_flushed() {
        OUT_EVENTS.fetch_add(1, Ordering::AcqRel);
    }

    const PIPE_NAME: &[u8] = b"\\\\.\\pipe\\aegis-mouth-health\0";

    pub fn server_loop(start_time: Instant) {
        START_TICK.call_once(|| unsafe { START_INSTANT = Some(start_time) });

        while !SHUTDOWN.load(Ordering::Acquire) {
            unsafe {
                let h_pipe = CreateNamedPipeA(
                    PIPE_NAME.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                    PIPE_MAX_INSTANCES,
                    4096, 4096, 0,
                    std::ptr::null_mut(),
                );
                if h_pipe.is_null() || h_pipe as usize == usize::MAX {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }

                let h_event = CreateEventW(
                    std::ptr::null_mut(), 1, 0, std::ptr::null(),
                );
                if h_event.is_null() {
                    CloseHandle(h_pipe);
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }

                let mut overlapped: Overlapped = Default::default();
                overlapped.h_event = h_event;
                let connected = ConnectNamedPipe(h_pipe, &mut overlapped);
                if connected == 0 {
                    let err = GetLastError();
                    if err != ERROR_IO_PENDING && err != ERROR_PIPE_CONNECTED {
                        CloseHandle(h_pipe);
                        CloseHandle(h_event);
                        continue;
                    }
                }

                let wait_result = WaitForSingleObject(h_event, 250);
                if wait_result == WAIT_TIMEOUT {
                    if SHUTDOWN.load(Ordering::Acquire) {
                        CancelIoEx(h_pipe, &mut overlapped);
                        CloseHandle(h_pipe);
                        CloseHandle(h_event);
                        break;
                    }
                    CancelIoEx(h_pipe, &mut overlapped);
                    CloseHandle(h_pipe);
                    CloseHandle(h_event);
                    continue;
                }
                if wait_result != WAIT_OBJECT_0 {
                    CloseHandle(h_pipe);
                    CloseHandle(h_event);
                    continue;
                }

                // Read request (we don't care about content, just respond).
                let mut req = [0u8; 128];
                let mut req_len: u32 = 0;
                let mut read_ov: Overlapped = Default::default();
                read_ov.h_event = h_event;
                ReadFile(h_pipe, req.as_mut_ptr(), req.len() as u32, &mut req_len, &mut read_ov);
                GetOverlappedResult(h_pipe, &mut read_ov, &mut req_len, 1);

                // Build JSON response.
                let now = GetTickCount64();
                let last_event = LAST_EVENT_TICK.load(Ordering::Acquire);
                let last_event_ms = super::last_event_age_ms(now, last_event);
                let uptime_ms = start_time.elapsed().as_millis() as u64;
                let latency_start = now;

                // F5: attest the actual daemon state. The old code hardcoded
                // deps core RUNNING, so a supervisor polling this pipe
                // believed the core was up while the daemon was down.
                // UNREACHABLE is a fact about this probe, not a core verdict.
                let core_state = match super::daemon_pipe::query_daemon_defcon() {
                    Some(_) => "RUNNING",
                    None => "UNREACHABLE",
                };

                let json = format!(
                    "{{\"op\":\"HEALTH\",\"state\":\"RUNNING\",\"status\":\"OK\",\
                     \"component\":\"mouth\",\"subsystem\":\"mouth\",\
                     \"version\":\"3.0.0\",\
                     \"pid\":{},\"uptime_ms\":{},\
                     \"last_event_ms\":{},\"probe_latency_ms\":{},\
                     \"counters\":{{\"in_events\":{},\"out_events\":{},\
                     \"errors\":{},\"dropped\":{}}},\
                     \"deps\":[{{\"name\":\"core\",\"state\":\"{core_state}\"}}]}}",
                    GetCurrentProcessId(),
                    uptime_ms,
                    last_event_ms,
                    GetTickCount64().saturating_sub(latency_start),
                    IN_EVENTS.load(Ordering::Acquire),
                    OUT_EVENTS.load(Ordering::Acquire),
                    ERRORS.load(Ordering::Acquire),
                    DROPPED.load(Ordering::Acquire),
                );

                let mut written: u32 = 0;
                let mut write_ov: Overlapped = Default::default();
                write_ov.h_event = h_event;
                WriteFile(
                    h_pipe,
                    json.as_ptr(),
                    json.len() as u32,
                    &mut written,
                    &mut write_ov,
                );
                GetOverlappedResult(h_pipe, &mut write_ov, &mut written, 1);
                FlushFileBuffers(h_pipe);
                note_response_flushed(); // counted once the reply is on the wire
                CloseHandle(h_pipe);
                CloseHandle(h_event);
            }
        }
    }

    /// Spawn the health server on a detached thread.
    pub fn spawn(start_time: Instant) {
        thread::spawn(move || {
            server_loop(start_time);
        });
    }
}

// =====================================================================
// DAEMON PIPE CLIENT — FE-DEF-095b: the daemon is the DEFCON authority
// =====================================================================
// Mouth projects daemon health (system.health → defcon_level/label from
// control/defcon.zig) and keeps its file-tail ladder only as a labeled
// diagnostic fallback. Std-only: raw Win32 FFI, no new dependencies, and
// no PEP contact (health is a read-only command). Non-Windows builds get
// a stub that always reports unreachable so `cargo test` stays portable.

/// Validate + extract daemon DEFCON from a raw control response.
/// Strict: level must be 1-5 AND the label must be the matching
/// MAXIMUM-vocabulary entry. Anything else is None (fall back, loudly
/// labeled — never render a mismatched pair).
fn parse_daemon_defcon(response: &str) -> Option<(u8, String)> {
    const LADDER: [&str; 6] = ["", "MAXIMUM", "SEVERE", "HIGH", "ELEVATED", "SAFE"];
    let level = extract_json_number(response, "defcon_level")?;
    if level < 1 || level > 5 {
        return None;
    }
    let label = extract_json_field(response, "defcon_label")?;
    if label.is_empty() || label != LADDER[level as usize] {
        return None;
    }
    Some((level as u8, label))
}

/// A BLOCKED claim counts only with a verified receipt + host effect.
/// Shared by the tail counters and the mitigation feed so the fallback
/// DEFCON ladder and the mitigation list can never disagree (F4: the old
/// tail counter fired on bare "Drop"/"Block" substrings).
fn is_confirmed_block(line: &str) -> bool {
    let policy = extract_json_field(line, "policy")
        .or_else(|| extract_json_field(line, "action"))
        .unwrap_or_default();
    // BE-EVI-097: writer emits lowercase pipeline tags.
    let policy_up = policy.to_uppercase();
    if policy_up != "DROP" && policy_up != "BLOCK" {
        return false;
    }
    let receipt_enforced = extract_json_field(line, "receipt_status")
        .or_else(|| extract_json_field(line, "status"))
        .or_else(|| extract_json_field(line, "enforcement_status"))
        .map(|value| value == "ENFORCED" || value == "enforced")
        .unwrap_or(false);
    let host_effect_confirmed = extract_json_field(line, "host_effect_confirmed")
        .map(|value| value == "true")
        .unwrap_or(false);
    receipt_enforced && host_effect_confirmed
}

/// Resolve which DEFCON to display: daemon authority wins, file ladder
/// survives explicitly labeled as derived.
fn resolve_defcon(daemon: Option<(u8, String)>, file_level: u8, file_label: &'static str) -> (u8, String, &'static str) {
    if let Some((level, label)) = daemon {
        return (level, label, "daemon");
    }
    (file_level, file_label.to_string(), "log-derived")
}

/// Annotation path = defcon_annotations.json next to the tailed log.
/// (The old code only worked when the log was named anomalous.json.)
fn annotation_for(log_path: &str) -> String {
    if let Some(idx) = log_path.rfind(|c| c == '/' || c == '\\') {
        format!("{}defcon_annotations.json", &log_path[..=idx])
    } else {
        "defcon_annotations.json".to_string()
    }
}

/// DEADCODE-QUARANTINE: age of the last processed event; 0 = none yet
/// (honest "never"), saturating so clock skew never underflows.
fn last_event_age_ms(now: u64, last_event: u64) -> u64 {
    if last_event == 0 {
        0
    } else {
        now.saturating_sub(last_event)
    }
}

#[cfg(windows)]
mod daemon_pipe {
    use super::parse_daemon_defcon;
    use std::time::{Duration, Instant};

    const GENERIC_READ: u32 = 0x80000000;
    const GENERIC_WRITE: u32 = 0x40000000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x40000000;
    const WAIT_OBJECT_0: u32 = 0;
    const READ_BUDGET_MS: u64 = 1000;
    const READ_CHUNK: u32 = 8192;
    const READ_CAP_BYTES: usize = 262144;

    const PIPE_NAME: &[u8] = b"\\\\.\\pipe\\aegis_control\0";
    const HEALTH_REQUEST: &[u8] = b"{\"command\":\"system.health\",\"payload\":{}}\0";

    #[repr(C)]
    #[derive(Default)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut std::ffi::c_void,
    }

    extern "system" {
        fn CreateFileA(
            name: *const u8,
            access: u32,
            share: u32,
            security: *mut std::ffi::c_void,
            creation: u32,
            flags: u32,
            template: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn WriteFile(
            handle: *mut std::ffi::c_void,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn ReadFile(
            handle: *mut std::ffi::c_void,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        fn CreateEventW(
            attrs: *mut std::ffi::c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
        fn GetOverlappedResult(
            handle: *mut std::ffi::c_void,
            overlapped: *mut Overlapped,
            bytes: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(
            handle: *mut std::ffi::c_void,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    fn invalid(handle: *mut std::ffi::c_void) -> bool {
        handle.is_null() || handle as usize == usize::MAX
    }

    /// Query system.health and extract daemon DEFCON. None on any failure
    /// (absent pipe, short write, read budget exhausted, invalid payload).
    /// Reads are overlapped with a total budget so a wedged daemon cannot
    /// hang the TUI loop; each 200 ms wait also re-checks the budget.
    pub fn query_daemon_defcon() -> Option<(u8, String)> {
        unsafe {
            let pipe = CreateFileA(
                PIPE_NAME.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            );
            if invalid(pipe) {
                return None;
            }
            // The request is NUL-terminated in the constant; the wire
            // envelope is the JSON bytes without the terminator.
            let mut written: u32 = 0;
            let mut write_ov: Overlapped = Default::default();
            let ok = WriteFile(
                pipe,
                HEALTH_REQUEST.as_ptr(),
                (HEALTH_REQUEST.len() - 1) as u32,
                &mut written,
                &mut write_ov,
            );
            // Overlapped write to a pipe: completion is effectively
            // immediate for a 40-byte message; a failed start means no
            // reader is serving this instance.
            if ok == 0 {
                CloseHandle(pipe);
                return None;
            }
            let event = CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
            if event.is_null() {
                CloseHandle(pipe);
                return None;
            }
            let start = Instant::now();
            let mut body: Vec<u8> = Vec::new();
            let result = loop {
                if start.elapsed() > Duration::from_millis(READ_BUDGET_MS) {
                    break None;
                }
                if body.len() >= READ_CAP_BYTES {
                    break None;
                }
                let mut chunk = [0u8; READ_CHUNK as usize];
                let mut got: u32 = 0;
                let mut read_ov: Overlapped = Default::default();
                read_ov.h_event = event;
                ReadFile(pipe, chunk.as_mut_ptr(), READ_CHUNK, &mut got, &mut read_ov);
                let wait = WaitForSingleObject(event, 200);
                if wait != WAIT_OBJECT_0 {
                    CancelIoEx(pipe, &mut read_ov);
                    continue;
                }
                let mut done: u32 = 0;
                if GetOverlappedResult(pipe, &mut read_ov, &mut done, 0) == 0 || done == 0 {
                    // No progress on a signaled read: server closed its end.
                    break None;
                }
                body.extend_from_slice(&chunk[..done as usize]);
                if let Ok(text) = std::str::from_utf8(&body) {
                    if let Some(found) = parse_daemon_defcon(text) {
                        break Some(found);
                    }
                }
            };
            CloseHandle(pipe);
            CloseHandle(event);
            result
        }
    }
}

#[cfg(not(windows))]
mod daemon_pipe {
    /// Non-Windows stub: no control pipe exists, always unreachable.
    pub fn query_daemon_defcon() -> Option<(u8, String)> {
        None
    }
}

// =====================================================================
// CLI ARGS (best practice: --log + --refresh, matching NOSE)
// =====================================================================

struct Config {
    log_path: String,
    annotation_path: String,
    refresh_ms: u64,
}

/// F4: where the live daemon log can live. Same newest-wins rule as the
/// desktop dashboard and aegisctl events: the service writes relative to
/// ITS cwd (System32), an interactive run relative to the repo.
#[cfg(windows)]
const SERVICE_LOG_PATH: &str = r"C:\Windows\System32\logs\aegis_core.ndjson";
#[cfg(not(windows))]
const SERVICE_LOG_PATH: &str = "/var/log/aegis_core.ndjson";

/// F4: newest existing candidate wins; explicit --log always wins over
/// both. Falls back to the CWD-relative default so a bare checkout
/// behaves exactly as before.
fn resolve_log_path_from(default_cwd_relative: &str, service_path: &str) -> String {
    let candidates = [
        PathBuf::from(service_path),
        PathBuf::from(default_cwd_relative),
    ];
    let mut best: Option<PathBuf> = None;
    let mut best_mtime = UNIX_EPOCH;
    for path in &candidates {
        if let Ok(meta) = fs::metadata(path) {
            if let Ok(mtime) = meta.modified() {
                if mtime > best_mtime {
                    best_mtime = mtime;
                    best = Some(path.clone());
                }
            }
        }
    }
    best.map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| default_cwd_relative.to_string())
}

fn resolve_log_path(default_cwd_relative: &str) -> String {
    resolve_log_path_from(default_cwd_relative, SERVICE_LOG_PATH)
}

fn parse_args() -> Config {
    let args: Vec<String> = env::args().collect();

    // G27 Gate-A: --version flag. Print SEMVER + exit 0 before any other
    // parsing so the supervisor (and tests/runtime/test_version.py) can
    // verify the binary is present and reports a parseable version.
    for arg in args.iter().skip(1) {
        if arg == "--version" || arg == "-v" || arg == "-V" {
            println!("aegis-mouth 3.0.0");
            std::process::exit(0);
        }
    }

    // F4: default to the canonical evidence log (GAP-4: anomalous.json is
    // the stale Brain format; the desktop dashboard moved off it long ago),
    // resolved newest-wins (service System32 log vs dev-tree log) unless
    // --log overrides explicitly.
    let mut log_path = resolve_log_path("logs/aegis_core.ndjson");
    let mut refresh_ms: u64 = 1000;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--log" => {
                if i + 1 < args.len() {
                    // Explicit --log always wins over auto-resolution.
                    log_path = args[i + 1].clone();
                    i += 1;
                }
            }
            "--refresh" => {
                if i + 1 < args.len() {
                    refresh_ms = args[i + 1].parse().unwrap_or(1000);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let annotation_path = annotation_for(&log_path);
    Config { log_path, annotation_path, refresh_ms }
}

// =====================================================================
// ANSI Colors + Cursor Control
// =====================================================================

const C_RESET: &str = "\x1b[0m";
const C_RED: &str = "\x1b[91;1m";
const C_ORANGE: &str = "\x1b[38;5;208m";
const C_YELLOW: &str = "\x1b[93m";
const C_GREEN: &str = "\x1b[92m";
const C_CYAN: &str = "\x1b[96;1m";
const C_MAGENTA: &str = "\x1b[95;1m";
const C_DIM: &str = "\x1b[2m";
const C_BOLD: &str = "\x1b[1m";
const C_WHITE: &str = "\x1b[97m";

// v3.0: Cursor-based rendering (no flickering)
const CURSOR_HOME: &str = "\x1b[H";
const CLEAR_BELOW: &str = "\x1b[J";
const CLEAR_SCREEN: &str = "\x1b[2J";

fn move_cursor_home() {
    print!("{CURSOR_HOME}");
}

fn clear_screen_full() {
    print!("{CLEAR_SCREEN}{CURSOR_HOME}");
}

// =====================================================================
// DEFCON Configuration (5 levels)
// =====================================================================
// DEFCON 5 = SAFE      (0 alerts)
// DEFCON 4 = ELEVATED  (1-5 alerts)
// DEFCON 3 = HIGH      (5+ alerts or 1+ critical)
// DEFCON 2 = SEVERE    (5+ critical or 3+ blocks)
// DEFCON 1 = MAXIMUM   (10+ critical or 5+ blocks or kernel threats)

struct DefconInfo {
    level: u8,
    label: &'static str,
    color: &'static str,
    description: &'static str,
    border_color: &'static str,  // v3.0: border color for DEFCON level
}

/// Full display record for one DEFCON level. Single constructor so the
/// daemon-authority path (FE-DEF-095b) and the file-tail fallback render
/// identical colors, labels, and descriptions for the same level.
fn defcon_for_level(level: u8) -> DefconInfo {
    match level {
        1 => DefconInfo { level: 1, label: "MAXIMUM", color: C_MAGENTA,
            description: "10+ critical / 5+ blocks / kernel threats",
            border_color: "\x1b[95m" },  // magenta border
        2 => DefconInfo { level: 2, label: "SEVERE", color: C_RED,
            description: "5+ critical or 3+ blocked IPs",
            border_color: "\x1b[91m" },  // red border
        3 => DefconInfo { level: 3, label: "HIGH", color: C_ORANGE,
            description: "5+ alerts or 1+ critical",
            border_color: "\x1b[38;5;208m" },  // orange border
        4 => DefconInfo { level: 4, label: "ELEVATED", color: C_YELLOW,
            description: "1-5 alerts detected",
            border_color: "\x1b[93m" },  // yellow border
        _ => DefconInfo { level: 5, label: "SAFE", color: C_GREEN,
            description: "0 alerts - Normal operations",
            border_color: "\x1b[92m" },  // green border
    }
}

fn calculate_defcon(total: usize, critical: usize, blocked: usize, kernel: usize) -> DefconInfo {
    if critical >= 10 || blocked >= 5 || kernel >= 3 {
        defcon_for_level(1)
    } else if critical >= 5 || blocked >= 3 {
        defcon_for_level(2)
    } else if total >= 5 || critical >= 1 {
        defcon_for_level(3)
    } else if total >= 1 {
        defcon_for_level(4)
    } else {
        defcon_for_level(5)
    }
}

// =====================================================================
// Alert Feed — Ring Buffer of recent alerts with detail
// v3.0: [Time] [Severity] [Source] → [Action Taken]
// =====================================================================

const ALERT_FEED_SIZE: usize = 8;

#[derive(Clone)]
struct AlertEntry {
    time: String,
    severity: String,
    source: String,
    action: String,
    runtime_id: String,
    event_id: String,
}

struct AlertFeed {
    entries: Vec<AlertEntry>,
}

impl AlertFeed {
    fn new() -> Self {
        AlertFeed { entries: Vec::with_capacity(ALERT_FEED_SIZE) }
    }

    fn push(&mut self, entry: AlertEntry) {
        if self.entries.len() >= ALERT_FEED_SIZE {
            self.entries.remove(0);
        }
        self.entries.push(entry);
    }

    fn push_from_log(&mut self, line: &str) {
        // Parse JSON line to extract alert info.
        // BE-EVI-097 canonical keys: the daemon writer emits ts_ms +
        // level (lowercase); legacy Brain lines carry timestamp +
        // severity. Prefer canonical, accept legacy.
        let time = extract_json_field(line, "ts_ms")
            .or_else(|| extract_json_field(line, "timestamp"))
            .unwrap_or_else(|| "-".to_string());
        let severity = extract_json_field(line, "level")
            .or_else(|| extract_json_field(line, "severity"))
            .unwrap_or_else(|| "Info".to_string());
        let source = extract_json_field(line, "source_ip")
            .or_else(|| extract_json_field(line, "src_ip"))
            .or_else(|| extract_json_field(line, "attack_type"))
            .unwrap_or_else(|| "unknown".to_string());
        let runtime_id = extract_json_field(line, "runtime_id").unwrap_or_else(|| "legacy".to_string());
        let event_id = extract_json_field(line, "event_id").unwrap_or_else(|| "?".to_string());

        // A policy decision is not a host effect.  Only an explicit
        // EnforcementReceipt with ENFORCED + host_effect_confirmed=true may
        // be rendered as BLOCKED; pending/authorized/simulated records stay
        // visible as their receipt state.
        let policy = extract_json_field(line, "policy")
            .or_else(|| extract_json_field(line, "action"))
            .unwrap_or_else(|| "Log".to_string());
        let host_effect_confirmed = extract_json_field(line, "host_effect_confirmed")
            .map(|value| value == "true")
            .unwrap_or(false);
        let receipt_enforced = extract_json_field(line, "receipt_status")
            .or_else(|| extract_json_field(line, "status"))
            .or_else(|| extract_json_field(line, "enforcement_status"))
            .map(|value| value == "ENFORCED" || value == "enforced")
            .unwrap_or(false);
        // BE-EVI-097: the writer emits lowercase pipeline tags
        // (block/alert/log); compare case-insensitively.
        let policy_up = policy.to_uppercase();
        let action = match policy_up.as_str() {
            "DROP" | "BLOCK" if receipt_enforced && host_effect_confirmed => "BLOCKED".to_string(),
            "DROP" | "BLOCK" => extract_json_field(line, "status")
                .or_else(|| extract_json_field(line, "enforcement_status"))
                .unwrap_or_else(|| "ENFORCEMENT_PENDING".to_string()),
            "ALERT" | "ALERTONLY" => "ALERTED".to_string(),
            "TERMINATE" | "KILL" => "TERMINATED".to_string(),
            _ => format!("{}", policy),
        };

        self.push(AlertEntry { time, severity, source, action, runtime_id, event_id });
    }
}

fn unescape_json_string(token: &str) -> Option<String> {
    // token includes the surrounding quotes. Handles the standard escapes;
    // \uXXXX decodes BMP code points (surrogates become U+FFFD).
    let inner = token.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                // W3-02: a \u escape is exactly four hex digits. Accepting a
                // short run (chars.by_ref().take(4)) let `\u41` decode as `A`.
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    let digit = chars.next()?;
                    if !digit.is_ascii_hexdigit() {
                        return None;
                    }
                    hex.push(digit);
                }
                let cp = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            }
            _ => return None,
        }
    }
    Some(out)
}

fn parse_json_value_top(s: &str) -> Option<String> {
    let first = s.chars().next()?;
    if first == '"' {
        // escape-aware scan for the closing quote
        let bytes = s.as_bytes();
        let mut esc = false;
        let mut j = 1usize;
        while j < bytes.len() {
            let c = bytes[j];
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                return unescape_json_string(&s[..=j]);
            }
            j += 1;
        }
        return None;
    }
    // W3-03: literals need a JSON token boundary after them (`truex` is not
    // `true`), and `null` is parsed explicitly instead of falling through to
    // the number arm where it became indistinguishable from a missing field.
    for literal in ["true", "false", "null"] {
        if let Some(rest) = s.strip_prefix(literal) {
            let boundary = match rest.chars().next() {
                None => true,
                Some(c) => c.is_ascii_whitespace() || matches!(c, ',' | '}' | ']'),
            };
            if boundary {
                return Some(literal.to_string());
            }
        }
    }
    // number token
    let end = s
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E')))
        .unwrap_or(s.len());
    if end > 0 {
        return Some(s[..end].to_string());
    }
    None
}

fn extract_json_field(line: &str, field: &str) -> Option<String> {
    // F-08: escape-aware PATH-AWARE scan (std-only by design - no serde).
    // Tracks nesting depth and the key path, so a key inside a nested
    // object or a string value is never mistaken for the envelope field.
    // Accepted locations: top level (`field`) and the control envelope's
    // `data` object (`data.field`) - the daemon health/record shapes.
    // String values with escaped quotes no longer truncate early.
    // W3-04 precedence is fixed and independent of key order: a top-level
    // `field` always wins over `data.field`; the nested value is used only
    // when no top-level key exists.
    let bytes = line.as_bytes();
    let mut depth: i32 = 0;
    let mut path: Vec<Option<String>> = Vec::new();
    let mut i = 0usize;
    let mut nested_value: Option<Option<String>> = None;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth >= 0 {
                    path.truncate(depth as usize);
                }
                i += 1;
            }
            b'"' => {
                // scan one string token (escape-aware)
                let mut j = i + 1;
                let mut esc = false;
                while j < bytes.len() {
                    let c = bytes[j];
                    if esc {
                        esc = false;
                    } else if c == b'\\' {
                        esc = true;
                    } else if c == b'"' {
                        break;
                    }
                    j += 1;
                }
                if j >= bytes.len() {
                    return None; // unterminated string
                }
                let token = &line[i..=j];
                let text = unescape_json_string(token);
                i = j + 1;
                if depth >= 1 {
                    // key context? next non-ws char must be ':'
                    let mut k = i;
                    while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b':' {
                        let d = depth as usize;
                        if path.len() < d {
                            path.resize(d, None);
                        }
                        let is_match = match (d, text.as_deref()) {
                            (1, Some(t)) => t == field,
                            (2, Some(t)) => path[0].as_deref() == Some("data") && t == field,
                            _ => false,
                        };
                        path[d - 1] = text;
                        if is_match {
                            k += 1;
                            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                                k += 1;
                            }
                            if k >= bytes.len() {
                                return None;
                            }
                            let value = parse_json_value_top(&line[k..]);
                            if d == 1 {
                                return value;
                            }
                            if nested_value.is_none() {
                                nested_value = Some(value);
                            }
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    nested_value.flatten()
}

fn extract_json_number(line: &str, field: &str) -> Option<u64> {
    extract_json_field(line, field)?.parse::<u64>().ok()
}

// =====================================================================
// Active Mitigations — Ring Buffer of recent enforcement actions
// v3.0: แสดง IP ที่ถูกบล็อก + Process ที่ถูก Terminate
// =====================================================================

const MITIGATION_FEED_SIZE: usize = 6;

#[derive(Clone)]
struct MitigationEntry {
    action: String,    // "BLOCKED IP" or "TERMINATED PID"
    target: String,    // IP address or PID
    reason: String,    // Why it was blocked
}

struct MitigationFeed {
    entries: Vec<MitigationEntry>,
}

impl MitigationFeed {
    fn new() -> Self {
        MitigationFeed { entries: Vec::with_capacity(MITIGATION_FEED_SIZE) }
    }

    fn push(&mut self, entry: MitigationEntry) {
        if self.entries.len() >= MITIGATION_FEED_SIZE {
            self.entries.remove(0);
        }
        self.entries.push(entry);
    }

    fn add_from_log(&mut self, line: &str) {
        // Only add a blocking mitigation when the receipt proves the host
        // effect (F4: shared is_confirmed_block rule — a decision/action
        // field alone is never sufficient evidence).
        let policy = extract_json_field(line, "policy")
            .or_else(|| extract_json_field(line, "action"))
            .unwrap_or_default();

        let is_block = is_confirmed_block(line);
        let is_terminate = policy == "Terminate" || policy == "Kill";

        if is_block || is_terminate {
            let source_ip = extract_json_field(line, "source_ip")
                .or_else(|| extract_json_field(line, "src_ip"))
                .unwrap_or_else(|| "unknown".to_string());
            let attack = extract_json_field(line, "attack_type")
                .or_else(|| extract_json_field(line, "category"))
                .unwrap_or_else(|| "policy violation".to_string());

            if is_block {
                self.push(MitigationEntry {
                    action: "BLOCKED IP".to_string(),
                    target: source_ip,
                    reason: attack,
                });
            } else {
                self.push(MitigationEntry {
                    action: "TERMINATED".to_string(),
                    target: source_ip,
                    reason: attack,
                });
            }
        }
    }
}

// =====================================================================
// Tail-F Log Reader (seek-to-end + read new lines only)
// =====================================================================

struct TailReader {
    file: File,
    offset: u64,
    initialized: bool,
}

struct LogStats {
    total_alerts: usize,
    critical_count: usize,
    blocked_count: usize,
    kernel_count: usize,
    last_threat: String,
    new_entries: usize,
}

impl TailReader {
    fn new(path: &str) -> Option<Self> {
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .ok()?;

        Some(TailReader {
            file,
            offset: 0,
            initialized: false,
        })
    }

    fn read_new_entries(&mut self) -> (LogStats, Vec<String>) {
        let mut stats = LogStats {
            total_alerts: 0,
            critical_count: 0,
            blocked_count: 0,
            kernel_count: 0,
            last_threat: String::from("None"),
            new_entries: 0,
        };
        let mut new_lines: Vec<String> = Vec::new();

        if !self.initialized {
            if let Ok(end_pos) = self.file.seek(SeekFrom::End(0)) {
                self.offset = end_pos;
            }
            self.initialized = true;
            return (stats, new_lines);
        }

        if self.file.seek(SeekFrom::Start(self.offset)).is_err() {
            return (stats, new_lines);
        }

        let reader = BufReader::new(&self.file);
        for line in reader.lines() {
            if let Ok(content) = line {
                if content.trim().is_empty() { continue; }
                stats.total_alerts += 1;
                stats.new_entries += 1;
                stats.last_threat = content.clone();
                new_lines.push(content.clone());

                // BE-EVI-097: canonical writer emits lowercase levels;
                // legacy Brain lines use capitalized. Count both.
                if content.contains("\"critical\"") || content.contains("\"Critical\"") { stats.critical_count += 1; }
                // F4: a bare policy label is not a host effect. Count a
                // block only with the same receipt rule the mitigation
                // feed uses, so the fallback ladder and the feed agree.
                if is_confirmed_block(&content) {
                    stats.blocked_count += 1;
                }
                if content.contains("\"Tier-3\"") || content.contains("\"KERNEL_FILE\"") || content.contains("\"KERNEL_PROCESS\"") {
                    stats.kernel_count += 1;
                }
            }
        }

        if let Ok(new_pos) = self.file.seek(SeekFrom::End(0)) {
            self.offset = new_pos;
        }

        (stats, new_lines)
    }
}

// =====================================================================
// Cumulative Stats
// =====================================================================

struct CumulativeStats {
    total_alerts: usize,
    critical_count: usize,
    blocked_count: usize,
    kernel_count: usize,
    last_threat: String,
}

impl CumulativeStats {
    fn new() -> Self {
        CumulativeStats {
            total_alerts: 0,
            critical_count: 0,
            blocked_count: 0,
            kernel_count: 0,
            last_threat: String::from("None"),
        }
    }

    fn merge(&mut self, new: &LogStats) {
        self.total_alerts += new.total_alerts;
        self.critical_count += new.critical_count;
        self.blocked_count += new.blocked_count;
        self.kernel_count += new.kernel_count;
        if new.last_threat != "None" {
            self.last_threat = new.last_threat.clone();
        }
    }
}

// =====================================================================
// Enforcement Log (write when DEFCON changes)
// =====================================================================

fn write_defcon_annotation_log(annotation_path: &str, level: u8, label: &str, prev_level: u8, stats: &CumulativeStats) {
    if let Some(parent) = std::path::Path::new(annotation_path).parent() {
        let _ = fs::create_dir_all(parent);
    }

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs();

    let action = if level < prev_level {
        "ESCALATE"
    } else if level > prev_level {
        "DE-ESCALATE"
    } else {
        "HOLD"
    };

    let entry = format!(
        r#"{{"timestamp":{ts},"component":"MOUTH","event":"defcon_change","defcon_level":{lvl},"defcon_label":"{lbl}","prev_level":{plvl},"action":"{act}","total_alerts":{total},"critical":{crit},"blocked":{blk},"kernel":{kern}}}"#,
        ts = timestamp,
        lvl = level,
        lbl = label,
        plvl = prev_level,
        act = action,
        total = stats.total_alerts,
        crit = stats.critical_count,
        blk = stats.blocked_count,
        kern = stats.kernel_count,
    );

    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(annotation_path)
    {
        let _ = writeln!(file, "{}", entry);
    }

    eprintln!("{}", entry);
}

// =====================================================================
// RENDER — v3.0: "ยามรักษาความปลอดภัย + กระบอกเสียง"
// Layout:
//   ┌─ DEFCON Border (color = threat level) ──────────────┐
//   │  ═══════════════════════════════════════════════════ │
//   │       AEGIS MOUTH v3.0 - DEFCON ENFORCER             │
//   │  ═══════════════════════════════════════════════════ │
//   │                                                       │
//   │  ██ DEFCON 3: HIGH ██     ← FOCAL POINT (large)     │
//   │  ▲ ESCALATED (was 4)      ← Change indicator        │
//   │  1  2  3  4  5            ← DEFCON bar              │
//   │  ─────────────────────────────────────────────────── │
//   │  [ ACTIVE MITIGATIONS ]    ← NEW in v3.0            │
//   │  BLOCKED IP  192.168.1.100  ← SYN Flood             │
//   │  BLOCKED IP  10.0.0.55      ← Port Scan             │
//   │  ─────────────────────────────────────────────────── │
//   │  [ ALERT FEED ]            ← Enhanced in v3.0       │
//   │  10:03:17 CRITICAL 192.168.1.100 → BLOCKED          │
//   │  10:03:15 HIGH     10.0.0.55     → ALERTED          │
//   │  ─────────────────────────────────────────────────── │
//   │  Stats: 12 alerts | 3 critical | 2 blocked          │
//   │  Annotations: logs/defcon_annotations.json (advisory only)  │
//   └───────────────────────────────────────────────────────┘
// =====================================================================

fn render_border_top(bc: &str) {
    println!("{bc}╔════════════════════════════════════════════════════════════╗{C_RESET}");
}

fn render_border_bottom(bc: &str) {
    println!("{bc}╚════════════════════════════════════════════════════════════╝{C_RESET}");
}

fn render_border_side(bc: &str, content: &str) {
    println!("{bc}║{C_RESET} {content:<62} {bc}║{C_RESET}", content=content);
}

fn render_separator(bc: &str) {
    println!("{bc}╟──────────────────────────────────────────────────────────╢{C_RESET}");
}

fn render_dashboard(
    stats: &CumulativeStats,
    defcon: &DefconInfo,
    defcon_source: &str,
    prev_level: u8,
    config: &Config,
    cycle: u64,
    new_entries: usize,
    alert_feed: &AlertFeed,
    mitigation_feed: &MitigationFeed,
) {
    let bc = defcon.border_color;  // DEFCON-aware border color

    if cycle == 0 {
        clear_screen_full();
    } else {
        move_cursor_home();
    }

    // ── Header ──
    render_border_top(bc);
    render_border_side(bc, &format!("{C_CYAN}{C_BOLD}   AEGIS MOUTH [Rust] v3.0 — DEFCON ENFORCER{C_RESET}"));
    render_border_side(bc, &format!("{C_DIM}   \"ยามรักษาความปลอดภัย + กระบอกเสียง\" — Alert + Mitigate + Enforce{C_RESET}"));
    render_separator(bc);

    // ── DEFCON Display — FOCAL POINT
    // Large DEFCON indicator with border and description
    let defcon_block = format!(
        "{color}{C_BOLD}  ████████ DEFCON {level}: {label} ████████{C_RESET}",
        color=defcon.color, level=defcon.level, label=defcon.label
    );
    render_border_side(bc, &defcon_block);
    render_border_side(bc, &format!("{C_DIM}  {desc}{C_RESET}", desc=defcon.description));
    // FE-DEF-095b: always show which authority produced this level.
    let source_note = if defcon_source == "daemon" {
        "source: daemon authority"
    } else {
        "source: log-derived (diagnostic)"
    };
    render_border_side(bc, &format!("{C_DIM}  {source_note}{C_RESET}"));

    // DEFCON change indicator with arrow
    if defcon.level != prev_level {
        let arrow = if defcon.level < prev_level { "▲ ESCALATED" } else { "▼ DE-ESCALATED" };
        let arrow_color = if defcon.level < prev_level { C_RED } else { C_GREEN };
        render_border_side(bc, &format!("  {arrow_color}{C_BOLD}{arrow}{C_RESET} (was DEFCON {prev_level})"));
    } else {
        render_border_side(bc, "");
    }

    // DEFCON Bar (visual bar with filled/empty blocks) - wider bar
    let mut bar_str = String::from("  DEFCON BAR: ");
    for i in 1..=5 {
        if i >= defcon.level {
            bar_str.push_str(&format!("{color}███{C_RESET} ", color=defcon.color));
        } else {
            bar_str.push_str(&format!("{C_DIM}---{C_RESET} "));
        }
    }
    bar_str.push_str("  1  2  3  4  5");
    render_border_side(bc, &bar_str);

    render_separator(bc);

    // ── Active Mitigations — NEW in v3.0 ──
    render_border_side(bc, &format!("{C_RED}{C_BOLD}[ ACTIVE MITIGATIONS ]{C_RESET}"));

    if mitigation_feed.entries.is_empty() {
        render_border_side(bc, &format!("  {C_DIM}No active mitigations — system is clean{C_RESET}"));
    } else {
        for entry in mitigation_feed.entries.iter().rev().take(5) {
            let action_color = if entry.action.starts_with("BLOCKED") { C_RED } else { C_ORANGE };
            // Truncate target for display
            let target_display = if entry.target.len() > 20 {
                format!("{}...", &entry.target[..17])
            } else {
                entry.target.clone()
            };
            // Truncate reason for display
            let reason_display = if entry.reason.len() > 25 {
                format!("{}...", &entry.reason[..22])
            } else {
                entry.reason.clone()
            };
            render_border_side(bc, &format!(
                "  {action_color}{action:<16}{C_RESET} {C_WHITE}{target:<22}{C_RESET} {C_DIM}{reason}{C_RESET}",
                action=entry.action, target=target_display, reason=reason_display
            ));
        }
    }

    render_separator(bc);

    // ── Alert Feed — Enhanced in v3.0 ──
    render_border_side(bc, &format!("{C_YELLOW}{C_BOLD}[ ALERT FEED ]{C_RESET}  {C_DIM}[HH:MM:SS] [Sev] [Source] -> [Action]{C_RESET}"));

    if alert_feed.entries.is_empty() {
        render_border_side(bc, &format!("  {C_DIM}>> Waiting for anomalous events...{C_RESET}"));
    } else {
        for entry in alert_feed.entries.iter().rev().take(6) {
            let sev_color = match entry.severity.as_str() {
                "Critical" => C_MAGENTA,
                "High" => C_RED,
                "Medium" | "Elevated" => C_ORANGE,
                "Low" | "Info" => C_YELLOW,
                _ => C_WHITE,
            };
            let act_color = match entry.action.as_str() {
                "BLOCKED" => C_RED,
                "TERMINATED" => C_MAGENTA,
                "ALERTED" => C_YELLOW,
                _ => C_DIM,
            };
            // Truncate source for display
            let src_display = if entry.source.len() > 20 {
                format!("{}...", &entry.source[..17])
            } else {
                entry.source.clone()
            };
            // Truncate time to just HH:MM:SS
            let time_short = if entry.time.len() > 8 {
                // Try to extract time portion from ISO timestamp
                if let Some(space_idx) = entry.time.find('T') {
                    let time_part = &entry.time[space_idx + 1..];
                    if time_part.len() >= 8 {
                        &time_part[..8]
                    } else {
                        &entry.time[..8]
                    }
                } else {
                    &entry.time[..8]
                }
            } else {
                &entry.time
            };
            render_border_side(bc, &format!(
                "  {C_DIM}{time_short:<8}{C_RESET} {sev_color}{sev:<8}{C_RESET} {C_WHITE}{src_display:<20}{C_RESET} {act_color}→ {act}{C_RESET} {C_DIM}id={runtime}:{event}{C_RESET}",
                time_short=time_short, sev=entry.severity, src_display=src_display, act=entry.action,
                runtime=&entry.runtime_id[..entry.runtime_id.len().min(8)], event=entry.event_id
            ));
        }
    }

    render_separator(bc);

    // ── Threat Statistics (compact but wider) ──
    render_border_side(bc, &format!("{C_CYAN}[ THREAT STATS ]{C_RESET}"));
    render_border_side(bc, &format!(
        "  {total}  {crit}  {blk}  {kern}  {new}",
        total=stats.total_alerts, crit=stats.critical_count, blk=stats.blocked_count,
        kern=stats.kernel_count, new=new_entries
    ));
    // Simplified stats line due to format complexity

    // ── Footer ──
    render_separator(bc);
    let refresh_secs = config.refresh_ms as f64 / 1000.0;
    render_border_side(bc, &format!(
        "{C_GREEN}[ OBSERVE ONLY ]{C_RESET} │ {refresh_secs:.1}s │ Cycle {cycle}",
        refresh_secs=refresh_secs, cycle=cycle
    ));
    render_border_bottom(bc);

    // Clear any leftover content from previous render
    print!("{CLEAR_BELOW}");
}

#[cfg(test)]
mod receipt_tests {
    use super::{
        annotation_for, defcon_for_level, extract_json_field, is_confirmed_block,
        last_event_age_ms, parse_daemon_defcon, resolve_defcon, resolve_log_path_from, AlertFeed,
        MitigationFeed,
    };

    #[test]
    fn parses_boolean_host_effect_confirmation() {
        let line = r#"{"status":"SIMULATED","host_effect_confirmed":false}"#;
        assert_eq!(extract_json_field(line, "host_effect_confirmed"), Some("false".to_string()));
    }

    #[test]
    fn unicode_escape_requires_four_hex_digits() {
        assert_eq!(extract_json_field(r#"{"x":"\u0041"}"#, "x"), Some("A".to_string()));
        assert_eq!(extract_json_field(r#"{"x":"\u41"}"#, "x"), None);
        assert_eq!(extract_json_field(r#"{"x":"\uZZZZ"}"#, "x"), None);
    }

    #[test]
    fn literals_require_token_boundary_and_null_is_explicit() {
        assert_eq!(extract_json_field(r#"{"x":true}"#, "x"), Some("true".to_string()));
        assert_eq!(extract_json_field(r#"{"x":truex}"#, "x"), None);
        assert_eq!(extract_json_field(r#"{"x":falsex}"#, "x"), None);
        assert_eq!(extract_json_field(r#"{"x":null}"#, "x"), Some("null".to_string()));
        assert_eq!(extract_json_field(r#"{"x":nullx}"#, "x"), None);
    }

    #[test]
    fn top_level_field_precedes_nested_data_field() {
        assert_eq!(
            extract_json_field(r#"{"data":{"x":"nested"},"x":"top"}"#, "x"),
            Some("top".to_string())
        );
        assert_eq!(
            extract_json_field(r#"{"x":"top","data":{"x":"nested"}}"#, "x"),
            Some("top".to_string())
        );
        assert_eq!(
            extract_json_field(r#"{"data":{"x":"nested"}}"#, "x"),
            Some("nested".to_string())
        );
        assert_eq!(extract_json_field(r#"{"other":{"x":"wrong"}}"#, "x"), None);
    }

    #[test]
    fn block_decision_without_receipt_proof_is_not_mitigation() {
        let line = r#"{"policy":"BLOCK","status":"AUTHORIZED","host_effect_confirmed":false}"#;
        let mut feed = MitigationFeed::new();
        feed.add_from_log(line);
        assert!(feed.entries.is_empty());
    }

    #[test]
    fn enforced_receipt_with_host_proof_is_mitigation() {
        let line = r#"{"policy":"BLOCK","status":"ENFORCED","host_effect_confirmed":true,"source_ip":"10.0.0.1"}"#;
        let mut feed = MitigationFeed::new();
        feed.add_from_log(line);
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].action, "BLOCKED IP");
    }

    #[test]
    fn alert_feed_shows_pending_state_without_claiming_blocked() {
        let line = r#"{"policy":"BLOCK","status":"PENDING","host_effect_confirmed":false}"#;
        let mut feed = AlertFeed::new();
        feed.push_from_log(line);
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].action, "PENDING");
    }

    #[test]
    fn confirmed_block_rule_matches_the_mitigation_feed() {
        // F4: one rule shared by tail counters and the feed.
        assert!(is_confirmed_block(r#"{"policy":"BLOCK","status":"ENFORCED","host_effect_confirmed":true}"#));
        assert!(is_confirmed_block(r#"{"action":"Drop","receipt_status":"ENFORCED","host_effect_confirmed":true}"#));
        // BE-EVI-097: canonical writer lines (lowercase tags).
        assert!(is_confirmed_block(r#"{"policy":"block","enforcement_status":"enforced","host_effect_confirmed":true,"filter_id":301}"#));
        assert!(!is_confirmed_block(r#"{"policy":"block","enforcement_status":"observed","host_effect_confirmed":false}"#));
        assert!(!is_confirmed_block(r#"{"policy":"BLOCK","status":"ENFORCED","host_effect_confirmed":false}"#));
        assert!(!is_confirmed_block(r#"{"policy":"BLOCK","status":"PENDING","host_effect_confirmed":false}"#));
        assert!(!is_confirmed_block(r#"{"policy":"Alert","status":"ENFORCED","host_effect_confirmed":true}"#));
        assert!(!is_confirmed_block("not json"));
    }

    #[test]
    fn alert_feed_reads_canonical_writer_keys() {
        // BE-EVI-097: ts_ms/level/policy lowercase writer line parses
        // into a BLOCKED feed entry with a real timestamp.
        let line = r#"{"ts_ms":1791296893400,"mono_ns":1,"level":"critical","event":"signature_match","rule":"4237725842","src_ip":"192.168.1.100","src_port":1234,"session_id":7,"payload_len":3,"policy":"block","policy_id":4,"event_id":201,"trace_id":202,"audit_id":203,"enforcement_status":"enforced","host_effect_confirmed":true,"filter_id":301,"request_id":302,"decision":"block","provider":"wfp","receipt_version":1}"#;
        let mut feed = AlertFeed::new();
        feed.push_from_log(line);
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].action, "BLOCKED");
        assert_eq!(feed.entries[0].source, "192.168.1.100");
        assert_eq!(feed.entries[0].time, "1791296893400");
        // Observed (unconfirmed) writer line never claims BLOCKED.
        let line2 = r#"{"ts_ms":1791296893401,"level":"warn","event":"signature_match","rule":"1","src_ip":"10.0.0.1","policy":"alert","enforcement_status":"observed","host_effect_confirmed":false,"filter_id":0,"request_id":0}"#;
        let mut feed2 = AlertFeed::new();
        feed2.push_from_log(line2);
        assert_eq!(feed2.entries[0].action, "ALERTED");
    }

    #[test]
    fn log_path_prefers_newest_candidate() {
        // F4: tmp-only fixtures, never the repo tree. Mirrors the desktop
        // dashboard and aegisctl events newest-wins rule, in both orders.
        let dir = std::env::temp_dir().join("aegis_mouth_f4_test");
        let _ = std::fs::create_dir_all(&dir);
        let old = dir.join("old.ndjson");
        let new = dir.join("new.ndjson");
        let missing = dir.join("missing.ndjson");
        std::fs::write(&old, "{}\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&new, "{}\n").unwrap();
        let old_s = old.to_string_lossy().into_owned();
        let new_s = new.to_string_lossy().into_owned();
        let missing_s = missing.to_string_lossy().into_owned();
        assert_eq!(resolve_log_path_from(&old_s, &new_s), new_s);
        assert_eq!(resolve_log_path_from(&new_s, &old_s), new_s);
        assert_eq!(resolve_log_path_from(&missing_s, &new_s), new_s);
        assert_eq!(
            resolve_log_path_from(&missing_s, &dir.join("also-missing.ndjson").to_string_lossy().into_owned()),
            missing_s
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_defcon_parses_valid_health_and_rejects_garbage() {
        // FE-DEF-095b: strict pair validation.
        let ok = r#"{"ok":true,"data":{"defcon_level":3,"defcon_label":"HIGH"}}"#;
        assert_eq!(parse_daemon_defcon(ok), Some((3, "HIGH".to_string())));
        assert_eq!(parse_daemon_defcon(r#"{"data":{"defcon_level":1,"defcon_label":"MAXIMUM"}}"#), Some((1, "MAXIMUM".to_string())));
        // Negative controls: out-of-range, mismatched, missing, garbage.
        assert_eq!(parse_daemon_defcon(r#"{"data":{"defcon_level":9,"defcon_label":"MAXIMUM"}}"#), None);
        assert_eq!(parse_daemon_defcon(r#"{"data":{"defcon_level":0,"defcon_label":"SAFE"}}"#), None);
        assert_eq!(parse_daemon_defcon(r#"{"data":{"defcon_level":2,"defcon_label":"SAFE"}}"#), None);
        assert_eq!(parse_daemon_defcon(r#"{"data":{"defcon_level":2}}"#), None);
        assert_eq!(parse_daemon_defcon(r#"{"data":{}}"#), None);
        assert_eq!(parse_daemon_defcon("not json"), None);
        assert_eq!(parse_daemon_defcon(""), None);
    }

    #[test]
    fn resolve_prefers_daemon_and_labels_the_fallback() {
        let (level, label, source) = resolve_defcon(Some((3, "HIGH".to_string())), 5, "SAFE");
        assert_eq!((level, label.as_str(), source), (3, "HIGH", "daemon"));
        let (level, label, source) = resolve_defcon(None, 5, "SAFE");
        assert_eq!((level, label.as_str(), source), (5, "SAFE", "log-derived"));
    }

    #[test]
    fn annotation_sits_next_to_the_tailed_log() {
        assert_eq!(annotation_for("logs/aegis_core.ndjson"), "logs/defcon_annotations.json");
        assert_eq!(annotation_for("logs\\aegis_core.ndjson"), "logs\\defcon_annotations.json");
        assert_eq!(annotation_for("logs/anomalous.json"), "logs/defcon_annotations.json");
        assert_eq!(annotation_for("bare.ndjson"), "defcon_annotations.json");
    }

    #[test]
    fn daemon_levels_map_to_the_same_display_record() {
        // One constructor: daemon path and file path render identically.
        assert_eq!(defcon_for_level(1).label, "MAXIMUM");
        assert_eq!(defcon_for_level(2).label, "SEVERE");
        assert_eq!(defcon_for_level(3).label, "HIGH");
        assert_eq!(defcon_for_level(4).label, "ELEVATED");
        assert_eq!(defcon_for_level(5).label, "SAFE");
        assert_eq!(defcon_for_level(99).label, "SAFE");
    }

    #[test]
    fn last_event_age_is_honest_and_saturating() {
        // DEADCODE-QUARANTINE: 0 = never processed (honest), clock skew
        // must clamp instead of underflowing a u64 subtraction.
        assert_eq!(last_event_age_ms(5000, 0), 0);
        assert_eq!(last_event_age_ms(5000, 4000), 1000);
        assert_eq!(last_event_age_ms(4000, 5000), 0);
    }
}

// =====================================================================
// HEALTH COUNTER PINS (DEADCODE-QUARANTINE)
// =====================================================================
// The health pipe's counters must move with real work — the old response
// reported hardcoded zeros, so a supervisor could not tell a live tail
// loop from a wedged one. Windows-only because the pipe module itself is
// (non-Windows builds use the daemon_pipe stub).
#[cfg(all(test, windows))]
mod health_counter_tests {
    use std::sync::atomic::Ordering;

    use super::health_pipe::{
        note_log_event, note_response_flushed, IN_EVENTS, LAST_EVENT_TICK, OUT_EVENTS,
    };

    #[test]
    fn counters_move_with_real_work() {
        // Read-then-delta keeps the assertion order-independent; no other
        // test in this binary touches these statics.
        let in0 = IN_EVENTS.load(Ordering::Acquire);
        let out0 = OUT_EVENTS.load(Ordering::Acquire);
        note_log_event();
        note_log_event();
        note_response_flushed();
        assert_eq!(IN_EVENTS.load(Ordering::Acquire), in0 + 2);
        assert_eq!(OUT_EVENTS.load(Ordering::Acquire), out0 + 1);
        assert!(LAST_EVENT_TICK.load(Ordering::Acquire) > 0);
    }
}

// =====================================================================
// MAIN
// =====================================================================

fn main() {
    let config = parse_args();

    let start_time = Instant::now();

    // G35: spawn HEALTH pipe server (Gate-A conformance).
    // The thread runs in detached mode and exits when SHUTDOWN is set
    // or the process terminates.
    #[cfg(windows)]
    health_pipe::spawn(start_time);

    let mut cum_stats = CumulativeStats::new();
    let mut tail = TailReader::new(&config.log_path);
    let mut prev_defcon_level: u8 = 5;
    let mut cycle: u64 = 0;

    // v3.0: Alert feed + Mitigation feed
    let mut alert_feed = AlertFeed::new();
    let mut mitigation_feed = MitigationFeed::new();

    // Shutdown semantics (EVT-112): this loop has no graceful exit — the
    // SHUTDOWN flag is never set anywhere, so Ctrl+C terminates via the OS.
    // Accepted because the monitor is read-only (tail + queries, no state
    // to flush); adding a console handler needs runtime testing first.
    loop {
        let mut new_entries = 0;

        // Read new entries from log (tail-f pattern)
        if let Some(ref mut reader) = tail {
            let (new_stats, new_lines) = reader.read_new_entries();
            new_entries = new_stats.new_entries;
            cum_stats.merge(&new_stats);

            // v3.0: Feed new lines into alert_feed and mitigation_feed
            for line in &new_lines {
                alert_feed.push_from_log(line);
                mitigation_feed.add_from_log(line);
                // DEADCODE-QUARANTINE: health counters track the tail — the
                // displayed security events ARE the lines ingested here.
                #[cfg(windows)]
                health_pipe::note_log_event();
            }
        } else {
            tail = TailReader::new(&config.log_path);
        }

        // FE-DEF-095b: daemon health is the DEFCON authority. The file
        // ladder survives only as an explicitly labeled fallback so a
        // missing log can never display SAFE over live incidents.
        let file_defcon = calculate_defcon(
            cum_stats.total_alerts,
            cum_stats.critical_count,
            cum_stats.blocked_count,
            cum_stats.kernel_count,
        );
        let daemon = daemon_pipe::query_daemon_defcon();
        let (resolved_level, _, resolved_source) =
            resolve_defcon(daemon, file_defcon.level, file_defcon.label);
        let defcon = defcon_for_level(resolved_level);

        // Render dashboard (v3.0: with alert + mitigation feeds)
        render_dashboard(&cum_stats, &defcon, resolved_source, prev_defcon_level, &config, cycle, new_entries, &alert_feed, &mitigation_feed);

        // Write DEFCON annotation when the level changes (advisory only)
        if defcon.level != prev_defcon_level {
            write_defcon_annotation_log(
                &config.annotation_path,
                defcon.level,
                defcon.label,
                prev_defcon_level,
                &cum_stats,
            );

            // v3.0: Add DEFCON change to mitigation feed as well
            let action_label = if defcon.level < prev_defcon_level { "ESCALATED" } else { "DE-ESCALATED" };
            mitigation_feed.push(MitigationEntry {
                action: format!("DEFCON {}", action_label),
                target: format!("Level {} → {}", prev_defcon_level, defcon.level),
                reason: "Threat level change".to_string(),
            });
        }

        // Update state
        prev_defcon_level = defcon.level;
        cycle += 1;

        let _ = std::io::stdout().flush();
        thread::sleep(Duration::from_millis(config.refresh_ms));
    }
}
