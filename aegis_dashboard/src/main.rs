//! AEGIS NIDS Dashboard — Rust egui Web UI Command Center
//! ============================================================
//! Reads logs/anomalous.json and displays:
//!   - DEFCON level bar
//!   - Threat counters
//!   - Latest alerts table
//!   - System status panel
//!
//! Build:   cargo build --release
//! Run:     aegis_dashboard.exe
//!          (or via run_aegis.bat / aegis_daemon.py start)

use eframe::egui;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use std::time::Instant;

// One dark palette for the whole window. egui's defaults are grey-on-grey at
// this density; a single set of tokens keeps every panel readable and stops
// each section from inventing its own colour.
const PANEL_BG: egui::Color32 = egui::Color32::from_rgb(12, 18, 25);
const EDGE_BG: egui::Color32 = egui::Color32::from_rgb(9, 13, 18);
const ROW_BG: egui::Color32 = egui::Color32::from_rgb(17, 25, 33);
const MUTED_TEXT: egui::Color32 = egui::Color32::from_rgb(139, 160, 175);
const OK_COLOR: egui::Color32 = egui::Color32::from_rgb(74, 222, 128);
const WARN_COLOR: egui::Color32 = egui::Color32::from_rgb(245, 196, 81);
const BAD_COLOR: egui::Color32 = egui::Color32::from_rgb(248, 113, 113);

// Case-insensitive critical level detection
fn is_critical_level(level: &str) -> bool {
    level.eq_ignore_ascii_case("critical")
}

/// Status colour for a component or subsystem state. Unknown values stay
/// muted: the window must never invent a green it did not observe.
fn status_color(state: &str) -> egui::Color32 {
    match state.to_ascii_uppercase().as_str() {
        "RUNNING" | "READY" | "OK" | "ACTIVE" | "HEALTHY" | "LIVE" => OK_COLOR,
        "DEGRADED" | "STARTING" | "STALE" | "UNKNOWN" | "OPTIONAL" | "PARTIAL" => WARN_COLOR,
        "FAILED" | "STOPPED" | "VIOLATED" | "BROKEN" | "UNAVAILABLE" => BAD_COLOR,
        _ => MUTED_TEXT,
    }
}

fn muted(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.label(egui::RichText::new(text).small().color(MUTED_TEXT));
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(10.0);
    ui.label(egui::RichText::new(title).small().strong().color(MUTED_TEXT));
    ui.separator();
}

/// label / value row used by every small panel; the value keeps its colour so
/// state reads at a glance without a second column of words.
fn kv_row(ui: &mut egui::Ui, key: &str, value: impl Into<String>, color: egui::Color32) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(key).small().color(MUTED_TEXT));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(value).small().strong().color(color));
        });
    });
}

#[cfg(test)]
mod tests {
    use super::{is_critical_level, read_tail, resolve_defcon, resolve_log_path, AlertEntry, format_component};

    #[test]
    fn log_path_prefers_newest_candidate() {
        // F3: tmp-only fixtures, never the repo tree.
        let dir = std::env::temp_dir().join("aegis_dash_f3_test");
        let _ = std::fs::create_dir_all(&dir);
        let old = dir.join("old.ndjson");
        let new = dir.join("new.ndjson");
        std::fs::write(&old, "{}\n").unwrap();
        // Ensure distinct mtimes (FAT/1s granularity on some volumes).
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&new, "{}\n").unwrap();
        assert_eq!(resolve_log_path(&[old.clone(), new.clone()]), new);
        assert_eq!(resolve_log_path(&[new.clone(), old.clone()]), new);
        assert_eq!(
            resolve_log_path(&[dir.join("missing.ndjson"), new.clone()]),
            new
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_tail_returns_line_bounded_suffix() {
        // F3: the refresh loop must never half-parse a leading line.
        let dir = std::env::temp_dir().join("aegis_dash_f3_tail");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("log.ndjson");
        let mut content = String::new();
        for i in 0..100 {
            content.push_str(&format!("{{\"n\":{}}}\n", i));
        }
        std::fs::write(&path, &content).unwrap();
        // Whole file when smaller than the window.
        let all = read_tail(&path, 1_000_000).unwrap();
        assert_eq!(all.lines().count(), 100);
        // Bounded window: complete lines only, all from the tail.
        let tail = read_tail(&path, 100).unwrap();
        let lines: Vec<&str> = tail.lines().collect();
        assert!(!lines.is_empty() && lines.len() < 100);
        assert!(lines.iter().all(|l| l.starts_with("{\"n\":")));
        assert!(lines.last().unwrap().starts_with("{\"n\":99}"));
        // Missing file propagates the error (caller keeps old data).
        assert!(read_tail(&dir.join("nope.ndjson"), 100).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn critical_level_is_case_insensitive() {
        assert!(is_critical_level("critical"));
        assert!(is_critical_level("Critical"));
        assert!(is_critical_level("CRITICAL"));
        assert!(!is_critical_level("high"));
    }

    #[test]
    fn daemon_defcon_wins_over_file_tail() {
        // FE-DEF-095b: daemon health is the authority. A live DEFCON 3
        // projects HIGH even when the evidence file is empty (SAFE).
        let health: serde_json::Value =
            serde_json::from_str(r#"{"defcon_level":3,"defcon_label":"HIGH"}"#).unwrap();
        let (level, label, source) = resolve_defcon(&health, 5);
        assert_eq!((level, label, source), (3, "HIGH", "daemon"));
    }

    #[test]
    fn missing_daemon_defcon_falls_back_to_labeled_file_ladder() {
        // Pre-095a daemon (or unreachable control plane): the file ladder
        // survives explicitly labeled as derived, never as authority.
        let health: serde_json::Value = serde_json::from_str(r#"{"state":"X"}"#).unwrap();
        let (level, label, source) = resolve_defcon(&health, 5);
        assert_eq!((level, label, source), (5, "SAFE", "evidence-log"));
    }

    #[test]
    fn garbage_daemon_defcon_never_reaches_the_display() {
        for raw in [
            r#"{"defcon_level":9,"defcon_label":"MAXIMUM"}"#,
            r#"{"defcon_level":1,"defcon_label":""}"#,
            r#"{"defcon_level":"1","defcon_label":"MAXIMUM"}"#,
            r#"{"defcon_level":2,"defcon_label":"SAFE"}"#,
        ] {
            let health: serde_json::Value = serde_json::from_str(raw).unwrap();
            let (_, _, source) = resolve_defcon(&health, 4);
            assert_eq!(source, "evidence-log", "raw={raw}");
        }
    }

    #[test]
    fn writer_receipt_line_counts_as_confirmed_block() {
        // BE-EVI-097: a daemon-writer line with the full receipt set
        // satisfies confirmed_block(); an observed line never does.
        // serde_json ignores the writer's extra keys (policy_id, …).
        let enforced = r#"{"ts_ms":1791296893400,"mono_ns":1,"level":"critical","event":"signature_match","rule":"4237725842","src_ip":"192.168.1.100","src_port":1234,"session_id":7,"payload_len":3,"policy":"block","policy_id":4,"event_id":201,"trace_id":202,"audit_id":203,"enforcement_status":"enforced","host_effect_confirmed":true,"filter_id":301,"request_id":302,"decision":"block","provider":"wfp","receipt_version":1}"#;
        let entry: AlertEntry = serde_json::from_str(enforced).unwrap();
        assert_eq!(entry.rule, "4237725842");
        assert_eq!(entry.src_ip, "192.168.1.100");
        assert!(entry.confirmed_block());
        let observed = r#"{"ts_ms":1791296893401,"level":"warn","event":"signature_match","rule":"1","src_ip":"10.0.0.1","policy":"alert","enforcement_status":"observed","host_effect_confirmed":false,"filter_id":0,"request_id":0}"#;
        let entry: AlertEntry = serde_json::from_str(observed).unwrap();
        assert!(!entry.confirmed_block());
    }

    #[test]
    fn component_row_formats_identity_and_degrades() {
        // EVT-163: full entry renders name (lang) version — status;
        // an older snapshot without the block degrades to placeholders.
        let full: serde_json::Value = serde_json::from_str(
            r#"{"name":"AEGIS Nose","language":"Go","version":"5.0.0","status":"running"}"#,
        )
        .unwrap();
        assert_eq!(
            format_component(&full),
            "AEGIS Nose (Go) v5.0.0 — running"
        );
        let empty = serde_json::Value::Null;
        assert_eq!(format_component(&empty), "? (?) v? — unknown");
    }
}

/// FE-DEF-095b: resolve which DEFCON the dashboard displays.
///
/// Daemon health (control/defcon.zig via healthJson) wins whenever it
/// carries a valid level (1-5) with its matching MAXIMUM-vocabulary
/// label. Otherwise the file-tail ladder value is shown explicitly
/// labeled as derived — never silently promoted to authority.
fn resolve_defcon(health: &serde_json::Value, file_level: u8) -> (u8, &'static str, &'static str) {
    const LABELS: [&str; 6] = ["", "MAXIMUM", "SEVERE", "HIGH", "ELEVATED", "SAFE"];
    if let Some(level) = health.get("defcon_level").and_then(|v| v.as_u64()) {
        if (1..=5).contains(&level) {
            if let Some(label) = health.get("defcon_label").and_then(|v| v.as_str()) {
                let idx = level as usize;
                if !label.is_empty() && label == LABELS[idx] {
                    return (level as u8, LABELS[idx], "daemon");
                }
            }
        }
    }
    let idx = file_level.clamp(1, 5) as usize;
    (file_level.clamp(1, 5), LABELS[idx], "evidence-log")
}

// =====================================================================
// DATA TYPES
// =====================================================================

// GAP-4: Updated AlertEntry to match aegis_core.ndjson schema (was anomalous.json)
#[derive(Debug, Deserialize, Default, Clone)]
struct AlertEntry {
    #[serde(default)]
    ts_ms: i64,
    #[serde(default)]
    mono_ns: i64,
    #[serde(default)]
    level: String,
    #[serde(default)]
    event: String,
    #[serde(default)]
    rule: String,
    #[serde(default)]
    src_ip: String,
    #[serde(default)]
    src_port: i64,
    #[serde(default)]
    session_id: i64,
    #[serde(default)]
    ruleset_version: i64,
    #[serde(default)]
    payload_len: i64,
    #[serde(default)]
    enforcement_status: String,
    #[serde(default)]
    host_effect_confirmed: bool,
    #[serde(default)]
    filter_id: u64,
    #[serde(default)]
    request_id: u64,
    #[serde(default)]
    event_id: u64,
    #[serde(default)]
    runtime_id: String,
    #[serde(default)]
    source_event_id: u64,
    #[serde(default)]
    trace_id: u64,
    #[serde(default)]
    audit_id: u64,
}

impl AlertEntry {
    /// A policy/event label is not a host effect. Only a complete receipt can
    /// make this dashboard count a confirmed block.
    fn confirmed_block(&self) -> bool {
        self.enforcement_status.eq_ignore_ascii_case("enforced")
            && self.host_effect_confirmed
            && self.filter_id != 0
            && self.request_id != 0
            && self.event_id != 0
            && self.trace_id != 0
            && self.audit_id != 0
    }
}

#[derive(Debug, Deserialize, Default, Clone)]
struct RuleEntry {
    #[serde(default)]
    rule_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    layer: String,
}

/// LEAD-VIS-001: one advisory XDR incident (host-level correlation).
/// Degrades to placeholders on older aegisctl versions — never panics.
#[derive(Debug, Default, Clone)]
struct XdrIncident {
    id: u64,
    entity: String,
    severity: String,
    evidence: u64,
    confidence: u64,
    layers: String,
}

/// LEAD-VIS-001: one pipeline queue source (pushed/dropped/active) —
/// event-loss visibility on the operator surface.
#[derive(Debug, Default, Clone)]
struct QueueSource {
    name: String,
    pushed: u64,
    dropped: u64,
    active: u64,
}

fn parse_xdr_incidents(stdout: &[u8]) -> Option<Vec<XdrIncident>> {
    let v: serde_json::Value = serde_json::from_slice(stdout).ok()?;
    let arr = v.get("incidents")?.as_array()?;
    let sev = |s: i64| match s {
        0 => "Low",
        1 => "Medium",
        2 => "High",
        3 => "Critical",
        _ => "Emergency",
    };
    Some(arr.iter().map(|i| XdrIncident {
        id: i.get("id").and_then(|x| x.as_u64()).unwrap_or(0),
        entity: i.get("entity").and_then(|x| x.as_str()).unwrap_or("?").to_string(),
        severity: sev(i.get("severity").and_then(|x| x.as_i64()).unwrap_or(-1)).to_string(),
        evidence: i.get("evidence").and_then(|x| x.as_u64()).unwrap_or(0),
        confidence: i.get("confidence").and_then(|x| x.as_u64()).unwrap_or(0),
        layers: i
            .get("source_categories")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|c| c.as_str()).collect::<Vec<_>>().join(" + "))
            .unwrap_or_default(),
    }).collect())
}

fn parse_queue_sources(stdout: &[u8]) -> Option<Vec<QueueSource>> {
    let v: serde_json::Value = serde_json::from_slice(stdout).ok()?;
    let arr = v.get("by_source")?.as_array()?;
    Some(arr.iter().map(|s| QueueSource {
        name: s.get("name").and_then(|x| x.as_str()).unwrap_or("?").to_string(),
        pushed: s.get("pushed").and_then(|x| x.as_u64()).unwrap_or(0),
        dropped: s.get("dropped").and_then(|x| x.as_u64()).unwrap_or(0),
        active: s.get("active").and_then(|x| x.as_u64()).unwrap_or(0),
    }).collect())
}

#[derive(Debug, Deserialize, Default, Clone)]
struct RuntimeSnapshot {
    health: serde_json::Value,

    #[serde(default)]
    enforcement: serde_json::Value,

    metrics: serde_json::Value,
    forensic: serde_json::Value,

    // EVT-163: the five components as concepts (added by `aegisctl.py
    // snapshot`; default keeps older snapshots parsing).
    #[serde(default)]
    components: serde_json::Value,
}


/// One-line concept row for a component entry. Unknown fields degrade to
/// placeholders, never panic: the dashboard must survive older snapshots
/// that predate the components block.
#[allow(dead_code)] // the window renders components per field; tests pin this form
fn format_component(c: &serde_json::Value) -> String {
    let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("?");
    let lang = c.get("language").and_then(|v| v.as_str()).unwrap_or("?");
    let ver = c.get("version").and_then(|v| v.as_str()).unwrap_or("?");
    let status = c.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
    format!("{name} ({lang}) v{ver} — {status}")
}


// =====================================================================
// APP STATE
// =====================================================================

struct AegisDashboard {
    alerts: Vec<AlertEntry>,
    rules: Vec<RuleEntry>,
    total_alerts: usize,
    total_blocked: usize,
    total_critical: usize,
    total_high: usize,
    total_medium: usize,
    defcon_level: u8,
    defcon_source: &'static str,
    last_refresh: Instant,
    log_path: PathBuf,
    rules_path: PathBuf,
    auto_refresh: bool,
    refresh_interval: f32, // seconds
    last_refresh_ago: f32,
    runtime_snapshot: RuntimeSnapshot,
    control_available: bool,
    // Control-plane snapshot subprocess handling. The full snapshot costs
    // ~5-7s (forensics.verify alone is ~4.5s), so it must NEVER run on the
    // UI thread: a 1s refresh with Command::output() froze the window for
    // seconds at a time (spawning a new subprocess every second on top of
    // that hammered the single control pipe -> every display slowed down
    // and windows flashed). Now one python snapshot is launched at most
    // every 30s on a background thread; update() drains the finished one.
    control_rx: Option<mpsc::Receiver<std::process::Output>>,
    control_next_due: Instant,

    // LEAD-VIS-001: XDR incident correlation + per-source queue health.
    // Same discipline as the control snapshot: one aegisctl subprocess at a
    // time on a background thread (xdr list re-reads persisted snapshots;
    // queue reads live counters), drained in update(), never on the UI
    // thread. Both are advisory/read-only surfaces.
    xdr_rx: Option<mpsc::Receiver<std::process::Output>>,
    xdr_next_due: Instant,
    xdr_incidents: Vec<XdrIncident>,
    xdr_available: bool,
    queue_rx: Option<mpsc::Receiver<std::process::Output>>,
    queue_next_due: Instant,
    queue_sources: Vec<QueueSource>,
    queue_available: bool,

    // SENSOR-BIND-002: the acquisition binding is operator-switchable at
    // runtime, so the dashboard shows what the sensor is bound to and can
    // move it to another adapter without touching the service. Polled faster
    // than the full snapshot because a rebind is a deliberate operator act
    // and its effect (new packet source) must be visible immediately.
    sensor_bound: String,
    sensor_desired: String,
    sensor_generation: u64,
    sensor_adapters: Vec<SensorAdapter>,
    sensor_selected: usize,
    sensor_msg: Option<String>,
    sensor_rx: Option<mpsc::Receiver<std::process::Output>>,
    sensor_bind_rx: Option<mpsc::Receiver<std::process::Output>>,
    sensor_next_due: Instant,
}

#[derive(Clone, Default, serde::Deserialize)]
struct SensorAdapter {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Clone, Default, serde::Deserialize)]
struct SensorListData {
    #[serde(default)]
    bound: String,
    #[serde(default)]
    desired: String,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    adapters: Vec<SensorAdapter>,
}

/// One-line adapter label for the picker: the Npcap description an operator
/// recognises, plus the exact selector the sensor needs.
fn adapter_label(a: &SensorAdapter) -> String {
    let short = a.name.trim_start_matches("\\Device\\NPF_").to_string();
    if a.description.is_empty() {
        short
    } else {
        format!("{} [{}]", a.description, short)
    }
}

fn parse_sensor_list(bytes: &[u8]) -> Option<SensorListData> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let body = value.get("data").cloned().unwrap_or(value);
    serde_json::from_value(body).ok()
}

/// F3: where the live daemon log can live. The service writes relative
/// to ITS cwd (System32); an interactive run writes relative to the repo.
/// Candidates are ranked by freshness at startup, never hardcoded to one.
#[cfg(windows)]
const SERVICE_LOG_PATH: &str = r"C:\Windows\System32\logs\aegis_core.ndjson";
#[cfg(not(windows))]
const SERVICE_LOG_PATH: &str = "/var/log/aegis_core.ndjson";

/// DISPLAY-LIVE-001: the installed runtime writes its canonical evidence log
/// to an absolute directory (`core/log_paths.zig` — owner decision 2026-11-30),
/// and the aggregator honours `AEGIS_LOG_DIR`. Before this candidate existed the
/// dashboard resolved only the System32-relative and repo-relative paths, so on
/// the real host it tailed a file that no component writes: the display showed
/// old lines while the service logged 9 MB to D:\AEGIS\logs.
#[cfg(windows)]
const DEPLOY_LOG_DIR: &str = r"D:\AEGIS\logs";
#[cfg(not(windows))]
const DEPLOY_LOG_DIR: &str = "/var/lib/aegis/logs";

/// Deployment log directory, `AEGIS_LOG_DIR` first (same variable the Go
/// aggregator reads), then the compiled default.
fn deploy_log_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("AEGIS_LOG_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    PathBuf::from(DEPLOY_LOG_DIR)
}

/// F3: newest existing candidate wins; the CWD-relative default is the
/// fallback so a bare checkout behaves exactly as before.
fn resolve_log_path(candidates: &[std::path::PathBuf]) -> std::path::PathBuf {
    let mut best: Option<std::path::PathBuf> = None;
    let mut best_mtime = std::time::SystemTime::UNIX_EPOCH;
    for path in candidates {
        if let Ok(meta) = std::fs::metadata(path) {
            if let Ok(mtime) = meta.modified() {
                if mtime > best_mtime {
                    best_mtime = mtime;
                    best = Some(path.clone());
                }
            }
        }
    }
    best.unwrap_or_else(|| {
        candidates
            .last()
            .cloned()
            .unwrap_or_else(|| std::path::PathBuf::from("logs/aegis_core.ndjson"))
    })
}

/// F3: tail window for the 1s refresh loop. The live log grows past
/// megabytes; re-reading + re-parsing all of it every second is pure
/// UI-thread latency. Returns at most max_bytes ending on a line
/// boundary (a leading partial line is dropped, never half-parsed).
fn read_tail(path: &std::path::Path, max_bytes: u64) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    use std::io::{Read, Seek, SeekFrom};
    let mut file = file;
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        if let Some(pos) = text.find('\n') {
            text = text[pos + 1..].to_string();
        } else {
            text.clear();
        }
    }
    Ok(text)
}

impl AegisDashboard {
    fn new() -> Self {
        let base = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            alerts: Vec::new(),
            rules: Vec::new(),
            total_alerts: 0,
            total_blocked: 0,
            total_critical: 0,
            total_high: 0,
            total_medium: 0,
            defcon_level: 5,
            defcon_source: "evidence-log",
            last_refresh: Instant::now(),
            // F3: live-log resolution (service path vs dev-tree path,
            // newest wins) instead of a blind CWD-relative default that
            // showed 2 stale test lines while the service wrote elsewhere.
            log_path: resolve_log_path(&[
                std::path::PathBuf::from(SERVICE_LOG_PATH),
                base.join("logs").join("aegis_core.ndjson"),
                deploy_log_dir().join("aegis_core.ndjson"),
            ]),
            // The daemon and aegisctl share this canonical rules location.
            rules_path: base.join("configs").join("Rules.json"),
            auto_refresh: true,
            refresh_interval: 1.0,
            last_refresh_ago: 0.0,
            runtime_snapshot: RuntimeSnapshot::default(),
            control_available: false,
            control_rx: None,
            control_next_due: Instant::now(),
            xdr_rx: None,
            xdr_next_due: Instant::now(),
            xdr_incidents: Vec::new(),
            xdr_available: true,
            queue_rx: None,
            queue_next_due: Instant::now(),
            queue_sources: Vec::new(),
            queue_available: true,
            sensor_bound: String::new(),
            sensor_desired: String::new(),
            sensor_generation: 0,
            sensor_adapters: Vec::new(),
            sensor_selected: 0,
            sensor_msg: None,
            sensor_rx: None,
            sensor_bind_rx: None,
            sensor_next_due: Instant::now(),
        }
    }

    /// Launch `aegisctl.py sensor <args>` on a background thread. One at a
    /// time: the control pipe is shared and a rebind is not a spectator sport.
    fn spawn_sensor_cmd(&self, args: Vec<String>) -> Option<mpsc::Receiver<std::process::Output>> {
        let (tx, rx) = mpsc::channel::<std::process::Output>();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        thread::spawn(move || {
            let mut cmd = Command::new("python");
            cmd.args(["tools/aegisctl.py", "sensor"])
                .args(args)
                .current_dir(cwd);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            if let Ok(output) = cmd.output() {
                let _ = tx.send(output);
            }
        });
        Some(rx)
    }

    fn refresh_sensor(&mut self) {
        if let Some(rx) = self.sensor_bind_rx.take() {
            match rx.try_recv() {
                Ok(output) => {
                    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    let brief: String = text.chars().take(160).collect();
                    self.sensor_msg = Some(if output.status.success() {
                        format!("rebind accepted: {brief}")
                    } else {
                        format!("rebind failed: {brief}")
                    });
                    self.sensor_next_due = Instant::now();
                }
                Err(mpsc::TryRecvError::Empty) => self.sensor_bind_rx = Some(rx),
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }

        if let Some(rx) = self.sensor_rx.take() {
            match rx.try_recv() {
                Ok(output) => {
                    if output.status.success() {
                        if let Some(data) = parse_sensor_list(&output.stdout) {
                            self.sensor_bound = data.bound;
                            self.sensor_desired = data.desired;
                            self.sensor_generation = data.generation;
                            if !data.adapters.is_empty() {
                                let previous = self
                                    .sensor_adapters
                                    .get(self.sensor_selected)
                                    .map(|a| a.name.clone());
                                self.sensor_adapters = data.adapters;
                                if let Some(previous) = previous {
                                    if let Some(idx) =
                                        self.sensor_adapters.iter().position(|a| a.name == previous)
                                    {
                                        self.sensor_selected = idx;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => self.sensor_rx = Some(rx),
                Err(mpsc::TryRecvError::Disconnected) => {}
            }
        }

        if self.sensor_rx.is_none()
            && self.sensor_bind_rx.is_none()
            && Instant::now() >= self.sensor_next_due
        {
            self.sensor_next_due = Instant::now() + Duration::from_secs(5);
            if let Some(rx) = self.spawn_sensor_cmd(vec!["list".to_string(), "--json".to_string()]) {
                self.sensor_rx = Some(rx);
            }
        }
    }

    fn bind_sensor(&mut self, iface: String) {
        let target = if iface.is_empty() { "auto".to_string() } else { iface };
        self.sensor_msg = Some(format!("requesting {target}..."));
        if let Some(rx) = self.spawn_sensor_cmd(vec![
            "bind".to_string(),
            target,
            "--json".to_string(),
        ]) {
            self.sensor_bind_rx = Some(rx);
        }
        self.sensor_next_due = Instant::now();
    }

    fn refresh_control_snapshot(&mut self) {
        // Drain a finished background snapshot (never block on launch).
        if let Some(rx) = self.control_rx.take() {
            match rx.try_recv() {
                Ok(output) => {
                    if output.status.success() {
                        if let Ok(snapshot) = serde_json::from_slice::<RuntimeSnapshot>(&output.stdout) {
                            self.runtime_snapshot = snapshot;
                            self.control_available = true;
                            return;
                        }
                    }
                    self.control_available = false;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    // Still running; keep the receiver for the next drain.
                    self.control_rx = Some(rx);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.control_available = false;
                }
            }
        }
        // Launch one background snapshot at most every 30s, off the UI
        // thread: the subprocess (aegisctl.py snapshot) re-verifies the
        // forensic ring (~4.5s of the ~5s cost) and must not dominate the
        // shared control pipe. 30s is plenty for counters/DEFCON/enforcement
        // on an operator dashboard; the 1s evidence-feed refresh is separate.
        if self.control_rx.is_none() && Instant::now() >= self.control_next_due {
            self.control_next_due = Instant::now() + Duration::from_secs(30);
            let (tx, rx) = mpsc::channel::<std::process::Output>();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            thread::spawn(move || {
                let mut cmd = Command::new("python");
                cmd.args(["tools/aegisctl.py", "snapshot"])
                    .current_dir(cwd);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    // EVT-164: never allocate a console for the snapshot
                    // child. On a console-less parent each 30s tick flashed
                    // a blank Administrator python window; the flag is a
                    // no-op when the parent already has a console.
                    cmd.creation_flags(0x08000000);
                }
                let output = cmd.output();
                if let Ok(output) = output {
                    let _ = tx.send(output);
                }
            });
            self.control_rx = Some(rx);
        }
    }

    /// LEAD-VIS-001: poll XDR incidents + queue health on background
    /// threads (one subprocess each, at most every 30s), then drain any
    /// finished results. Both aegisctl calls are advisory/read-only.
    fn refresh_intel(&mut self) {
        // --- spawn -------------------------------------------------------
        if self.xdr_rx.is_none() && Instant::now() >= self.xdr_next_due {
            self.xdr_next_due = Instant::now() + Duration::from_secs(30);
            let (tx, rx) = mpsc::channel::<std::process::Output>();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            thread::spawn(move || {
                let mut cmd = Command::new("python");
                cmd.args(["tools/aegisctl.py", "xdr", "list", "--json"])
                    .current_dir(cwd);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x08000000); // EVT-164: no console flash
                }
                if let Ok(output) = cmd.output() {
                    let _ = tx.send(output);
                }
            });
            self.xdr_rx = Some(rx);
        }
        if self.queue_rx.is_none() && Instant::now() >= self.queue_next_due {
            self.queue_next_due = Instant::now() + Duration::from_secs(30);
            let (tx, rx) = mpsc::channel::<std::process::Output>();
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            thread::spawn(move || {
                let mut cmd = Command::new("python");
                cmd.args(["tools/aegisctl.py", "queue", "--json"])
                    .current_dir(cwd);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x08000000);
                }
                if let Ok(output) = cmd.output() {
                    let _ = tx.send(output);
                }
            });
            self.queue_rx = Some(rx);
        }
        // --- drain -------------------------------------------------------
        if let Some(rx) = &self.xdr_rx {
            match rx.try_recv() {
                Ok(out) => {
                    if out.status.success() {
                        if let Some(list) = parse_xdr_incidents(&out.stdout) {
                            self.xdr_incidents = list;
                            self.xdr_available = true;
                        }
                    } else {
                        self.xdr_available = false;
                    }
                    self.xdr_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.xdr_rx = None;
                    self.xdr_available = false;
                }
            }
        }
        if let Some(rx) = &self.queue_rx {
            match rx.try_recv() {
                Ok(out) => {
                    if out.status.success() {
                        if let Some(list) = parse_queue_sources(&out.stdout) {
                            self.queue_sources = list;
                            self.queue_available = true;
                        }
                    } else {
                        self.queue_available = false;
                    }
                    self.queue_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.queue_rx = None;
                    self.queue_available = false;
                }
            }
        }
    }

    fn refresh_data(&mut self) {
        self.refresh_control_snapshot();
        self.refresh_intel();
        self.refresh_sensor();
        // Read alerts
        self.alerts.clear();
        self.total_alerts = 0;
        self.total_blocked = 0;
        self.total_critical = 0;
        self.total_high = 0;
        self.total_medium = 0;

        // F3: tail window (256KB) instead of the whole multi-MB file.
        // Display keeps the last 50 alerts anyway; the window covers
        // thousands of recent lines at 1s refresh for ~zero UI latency.
        if let Ok(content) = read_tail(&self.log_path, 256 * 1024) {
            for line in content.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<AlertEntry>(line) {
                    self.total_alerts += 1;
                    if entry.confirmed_block() {
                        self.total_blocked += 1;
                    }
                    if is_critical_level(&entry.level) {
                        self.total_critical += 1;
                    } else if entry.level.eq_ignore_ascii_case("high") {
                        self.total_high += 1;
                    } else if entry.level.eq_ignore_ascii_case("medium") {
                        self.total_medium += 1;
                    }
                    self.alerts.push(entry);
                }
            }
        }

        // Keep last 50 alerts for display
        if self.alerts.len() > 50 {
            let start = self.alerts.len() - 50;
            self.alerts = self.alerts[start..].to_vec();
        }

        // Calculate DEFCON from the evidence file (fallback ladder only).
        // FE-DEF-095b: daemon health wins below; this value survives
        // explicitly labeled as derived when the daemon predates 095a
        // or the control plane is unreachable.
        // DEFCON-SEVERITY-001: same severity-weighted ladder as
        // control/defcon.zig. Detection VOLUME is not threat — the previous
        // `total_alerts >= 5` rung held a quiet host at HIGH forever because
        // routine informational rules fire constantly.
        let file_defcon_level = if self.total_critical >= 10 || self.total_blocked >= 5 {
            1
        } else if self.total_critical >= 5 || self.total_high >= 25 || self.total_blocked >= 3 {
            2
        } else if self.total_critical >= 1 || self.total_high >= 5 || self.total_medium >= 25 {
            3
        } else if self.total_high >= 1 || self.total_medium >= 1 {
            4
        } else {
            5
        };
        let (level, _, source) = resolve_defcon(&self.runtime_snapshot.health, file_defcon_level);
        self.defcon_level = level;
        self.defcon_source = source;

        // Read rules (count only)
        self.rules.clear();
        if let Ok(content) = fs::read_to_string(&self.rules_path) {
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(arr) = data.get("nids_rules").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Ok(rule) = serde_json::from_value::<RuleEntry>(item.clone()) {
                            self.rules.push(rule);
                        }
                    }
                }
            }
        }

        self.last_refresh = Instant::now();
    }
}

// =====================================================================
// EGUI APP IMPLEMENTATION
// =====================================================================

impl eframe::App for AegisDashboard {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // One style for the whole frame: consistent spacing, a dark panel
        // surface and a single accent set (see the colour tokens above).
        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.visuals = egui::Visuals::dark();
        style.visuals.panel_fill = PANEL_BG;
        style.visuals.window_fill = PANEL_BG;
        style.visuals.extreme_bg_color = EDGE_BG;
        style.visuals.faint_bg_color = ROW_BG;
        ctx.set_style(style);

        // Auto-refresh
        self.last_refresh_ago = self.last_refresh.elapsed().as_secs_f32();
        if self.auto_refresh && self.last_refresh_ago >= self.refresh_interval {
            self.refresh_data();
        }

        // ====== TOP PANEL: DEFCON ======
        egui::TopBottomPanel::top("top_panel").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("AEGIS NIDS").heading().strong());
                ui.label(egui::RichText::new("operator dashboard").color(MUTED_TEXT));
                ui.separator();

                let health_state = self
                    .runtime_snapshot
                    .health
                    .get("state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("UNKNOWN");
                let degraded = self
                    .runtime_snapshot
                    .health
                    .get("degraded")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let health_color =
                    if self.control_available && health_state == "RUNNING" && !degraded {
                        egui::Color32::GREEN
                    } else {
                        egui::Color32::YELLOW
                    };
                ui.colored_label(health_color, format!("RUNTIME: {}", health_state));
                ui.label(
                    egui::RichText::new(if self.control_available {
                        "control plane: live"
                    } else {
                        "control plane: unavailable"
                    })
                    .small()
                    .color(if self.control_available { MUTED_TEXT } else { WARN_COLOR }),
                );
                ui.separator();

                // DEFCON indicator
                let (defcon_color, defcon_label) = match self.defcon_level {
                    1 => (egui::Color32::from_rgb(255, 0, 255), "MAXIMUM"),
                    2 => (egui::Color32::from_rgb(255, 50, 50), "SEVERE"),
                    3 => (egui::Color32::from_rgb(255, 165, 0), "HIGH"),
                    4 => (egui::Color32::from_rgb(255, 255, 0), "ELEVATED"),
                    _ => (egui::Color32::from_rgb(0, 255, 0), "SAFE"),
                };

                ui.colored_label(
                    defcon_color,
                    format!("DEFCON {}: {}", self.defcon_level, defcon_label),
                );
                ui.small(format!(
                    "({})",
                    if self.defcon_source == "daemon" {
                        "daemon authority"
                    } else {
                        "evidence-log derived"
                    }
                ));

                ui.separator();

                // DEFCON bar
                for i in 1..=5u8 {
                    let active = i >= self.defcon_level;
                    let color = if active {
                        defcon_color
                    } else {
                        egui::Color32::from_rgb(60, 60, 60)
                    };
                    ui.colored_label(color, "██");
                }
                ui.label("1 2 3 4 5");

                ui.separator();

                // Counters
                ui.colored_label(
                    egui::Color32::YELLOW,
                    format!("Events: {}", self.total_alerts),
                );
                ui.colored_label(
                    egui::Color32::RED,
                    format!("Critical: {}", self.total_critical),
                );
                ui.colored_label(
                    egui::Color32::from_rgb(255, 165, 0),
                    format!("Blocked: {}", self.total_blocked),
                );
            });
        });

        // ====== BOTTOM PANEL: Controls ======
        egui::TopBottomPanel::bottom("bottom_panel").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.auto_refresh, "Auto-refresh");
                ui.add(
                    egui::Slider::new(&mut self.refresh_interval, 0.5..=5.0).text("Interval (s)"),
                );

                if ui.button("Refresh Now").clicked() {
                    self.refresh_data();
                }

                ui.separator();
                ui.label(format!("Rules loaded: {}", self.rules.len()));
                ui.label(format!("Evidence: {}", self.log_path.display()));
                ui.label(format!("Updated {:.1}s ago", self.last_refresh_ago));
            });
        });

        // ====== SIDE PANEL: Rule Summary ======
        // ====== SENSOR BAR: acquisition binding ======
        // Switching the sensor between adapters (a lab VMnet during an attack
        // demo, the physical link otherwise) is an acquisition change, never
        // a host effect. The bar shows the binding the runtime actually
        // started and repolls every 5s so a rebind is visible immediately.
        egui::TopBottomPanel::top("sensor_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("SENSOR");
                let bound_text = if self.sensor_bound.is_empty() {
                    "auto (sensor picks a non-loopback adapter)".to_string()
                } else {
                    self.sensor_bound.clone()
                };
                ui.monospace(bound_text);
                if !self.sensor_desired.is_empty() && self.sensor_desired != self.sensor_bound {
                    ui.colored_label(
                        egui::Color32::YELLOW,
                        format!("-> {}", self.sensor_desired),
                    );
                }
                ui.separator();

                let selected_label = self
                    .sensor_adapters
                    .get(self.sensor_selected)
                    .map(adapter_label)
                    .unwrap_or_else(|| "select adapter".to_string());
                egui::ComboBox::from_id_salt("sensor_adapter_pick")
                    .selected_text(selected_label)
                    .show_ui(ui, |ui| {
                        for (i, a) in self.sensor_adapters.iter().enumerate() {
                            if ui
                                .selectable_label(self.sensor_selected == i, adapter_label(a))
                                .clicked()
                            {
                                self.sensor_selected = i;
                            }
                        }
                    });

                let target = self
                    .sensor_adapters
                    .get(self.sensor_selected)
                    .map(|a| a.name.clone());
                if ui
                    .add_enabled(target.is_some(), egui::Button::new("Bind"))
                    .clicked()
                {
                    if let Some(name) = target {
                        self.bind_sensor(name);
                    }
                }
                if ui.button("Auto").clicked() {
                    self.bind_sensor(String::new());
                }
                ui.separator();
                ui.small(format!("gen {}", self.sensor_generation));
                if let Some(msg) = &self.sensor_msg {
                    ui.label(msg);
                }
            });
        });

        egui::SidePanel::left("rules_panel")
            .resizable(true)
            .default_width(330.0)
            .min_width(280.0)
            .show(ctx, |ui| {
                // EVT-163: the five components as concepts, each with the
                // language that owns it, its live pid/state and its role, so
                // the panel answers "what is running this host" without a
                // terminal. Unknown fields degrade to a muted note.
                section(ui, "COMPONENTS");
                if let Some(list) = self.runtime_snapshot.components.as_array() {
                    if list.is_empty() {
                        muted(ui, "no component data in this snapshot");
                    }
                    for c in list {
                        let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                        let lang = c.get("language").and_then(|v| v.as_str()).unwrap_or("?");
                        let ver = c.get("version").and_then(|v| v.as_str()).unwrap_or("?");
                        let status = c.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(name).strong());
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(status.to_uppercase())
                                            .small()
                                            .strong()
                                            .color(status_color(status)),
                                    );
                                },
                            );
                        });
                        muted(ui, format!("{} · v{}", lang, ver));
                        if let Some(role) = c.get("role").and_then(|v| v.as_str()) {
                            if !role.is_empty() {
                                muted(ui, role);
                            }
                        }
                        if let Some(detail) = c.get("detail").and_then(|v| v.as_str()) {
                            if !detail.is_empty() {
                                muted(ui, detail);
                            }
                        }
                        ui.add_space(6.0);
                    }
                } else {
                    muted(ui, "component data unavailable (snapshot predates the block)");
                }

                section(ui, "ENFORCEMENT POSTURE");
                {
                    let enforcement = &self.runtime_snapshot.enforcement;
                    let gate = enforcement.get("prevention_gate").and_then(|v| v.as_str()).unwrap_or("closed");
                    let mode = enforcement.get("enforcement_mode").and_then(|v| v.as_str()).unwrap_or("detection-only");
                    let host_effect = enforcement.get("host_effect_capable").and_then(|v| v.as_bool()).unwrap_or(false);
                    let provider = enforcement.get("provider_ready").and_then(|v| v.as_bool()).unwrap_or(false);
                    let tier3 = enforcement.get("tier3_enforcing").and_then(|v| v.as_bool()).unwrap_or(false);
                    kv_row(ui, "Gate", gate.to_uppercase(), if gate == "open" { OK_COLOR } else { MUTED_TEXT });
                    kv_row(ui, "Mode", mode, MUTED_TEXT);
                    kv_row(ui, "Host effect", if host_effect { "CAPABLE" } else { "NOT CAPABLE" }, if host_effect { WARN_COLOR } else { MUTED_TEXT });
                    kv_row(ui, "WFP provider", if provider { "READY" } else { "UNAVAILABLE" }, if provider { OK_COLOR } else { WARN_COLOR });
                    kv_row(ui, "Tier-3", if tier3 { "ENFORCING" } else { "DETECTION ONLY" }, if tier3 { WARN_COLOR } else { MUTED_TEXT });
                }

                section(ui, "FORENSICS & DATA PLANE");
                {
                    let integrity = self.runtime_snapshot.forensic.get("integrity").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let records = self.runtime_snapshot.forensic.get("records").and_then(|v| v.as_u64()).unwrap_or(0);
                    kv_row(ui, "Hash chain", integrity.to_uppercase(), status_color(integrity));
                    kv_row(ui, "Records", format!("{records}"), MUTED_TEXT);
                    let dp = self.runtime_snapshot.health.get("data_plane").cloned().unwrap_or_default();
                    let read = dp.get("nose_frames_read").and_then(|v| v.as_u64()).unwrap_or(0);
                    let submitted = dp.get("nose_frames_submitted").and_then(|v| v.as_u64()).unwrap_or(0);
                    let dropped = dp.get("nose_frames_dropped").and_then(|v| v.as_u64()).unwrap_or(0);
                    let loopback = dp.get("nose_interface_loopback").and_then(|v| v.as_bool()).unwrap_or(false);
                    kv_row(ui, "Frames read", format!("{read}"), MUTED_TEXT);
                    kv_row(ui, "Frames submitted", format!("{submitted}"), MUTED_TEXT);
                    kv_row(ui, "Frames dropped", format!("{dropped}"), if dropped > 0 { WARN_COLOR } else { MUTED_TEXT });
                    kv_row(ui, "Capture iface", if loopback { "LOOPBACK" } else { "non-loopback" }, if loopback { BAD_COLOR } else { OK_COLOR });
                }

                // LEAD-VIS-001: host-level XDR correlation panel
                section(ui, "XDR INCIDENTS (HOST CORRELATION)");
                if !self.xdr_available {
                    muted(ui, "aegisctl xdr unavailable (control pipe down?)");
                } else if self.xdr_incidents.is_empty() {
                    muted(ui, "no incidents in the current advisory window");
                } else {
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                        for inc in self.xdr_incidents.iter().take(20) {
                            let color = match inc.severity.as_str() {
                                "Critical" | "Emergency" => BAD_COLOR,
                                "High" => WARN_COLOR,
                                _ => MUTED_TEXT,
                            };
                            ui.colored_label(
                                color,
                                format!(
                                    "#{} {} — {} evidence, {}% confidence [{}]",
                                    inc.id, inc.entity, inc.evidence, inc.confidence, inc.layers
                                ),
                            );
                        }
                    });
                }

                // LEAD-VIS-001: per-source queue health (event-loss visibility)
                section(ui, "QUEUE PER-SOURCE HEALTH");
                if !self.queue_available {
                    muted(ui, "aegisctl queue unavailable (control pipe down?)");
                } else if self.queue_sources.is_empty() {
                    muted(ui, "no queue sources reported");
                } else {
                    for src in &self.queue_sources {
                        let drop_color = if src.dropped > 0 { BAD_COLOR } else { OK_COLOR };
                        ui.colored_label(
                            drop_color,
                            format!(
                                "{}: pushed {} · dropped {} · active {}",
                                src.name, src.pushed, src.dropped, src.active
                            ),
                        );
                    }
                    muted(ui, "pushed/dropped are lifetime counters (per boot); dropped > 0 means real event loss — investigate, never hide");
                }

                section(ui, "DETECTION RULES");
                muted(ui, format!("catalog {} · added rules are written by aegisctl rules add", self.rules.len()));
                ui.add_space(4.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for rule in &self.rules {
                        let is_block = rule.action.to_uppercase() == "BLOCK"
                            || rule.action.to_uppercase() == "DROP";
                        let color = if is_block {
                            egui::Color32::from_rgb(255, 100, 100)
                        } else {
                            egui::Color32::from_rgb(200, 200, 100)
                        };
                        ui.colored_label(color, format!("{} [{}]", rule.rule_id, rule.action));
                        let layer = if rule.layer.is_empty() {
                            "unknown"
                        } else {
                            &rule.layer
                        };
                        ui.label(format!("  {} | layer={}", rule.name, layer));
                        ui.add_space(4.0);
                    }
                });
            });

        // ====== CENTRAL PANEL: Alert Table ======
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.label(egui::RichText::new("Operations overview").heading().strong());
            muted(ui, "Derived from the canonical evidence log. Authoritative health and enforcement state come from the control plane (aegisctl status / health).");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.group(|ui| {
                    ui.label(egui::RichText::new("EVIDENCE EVENTS").small().strong().color(MUTED_TEXT));
                    ui.heading(format!("{}", self.total_alerts));
                    ui.small("records parsed");
                });
                ui.group(|ui| {
                    ui.label(egui::RichText::new("CRITICAL").small().strong().color(MUTED_TEXT));
                    ui.heading(format!("{}", self.total_critical));
                    ui.small("severity critical");
                });
                ui.group(|ui| {
                    ui.label(egui::RichText::new("CONFIRMED BLOCKS").small().strong().color(MUTED_TEXT));
                    ui.heading(format!("{}", self.total_blocked));
                    ui.small("valid receipts only");
                });
                ui.group(|ui| {
                    ui.label(egui::RichText::new("RULES").small().strong().color(MUTED_TEXT));
                    let active_rules = self.runtime_snapshot.health
                        .get("rules_loaded")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    ui.heading(format!("{}", active_rules));
                    ui.small(format!("active daemon rules | local catalog {}", self.rules.len()));
                });
                ui.group(|ui| {
                    ui.label(egui::RichText::new("FORENSICS").small().strong().color(MUTED_TEXT));
                    let integrity = self.runtime_snapshot.forensic.get("integrity").and_then(|v| v.as_str()).unwrap_or("unknown");
                    ui.heading(integrity);
                    ui.small("hash chain");
                });
            });
            let workers = self.runtime_snapshot.health.get("workers").cloned().unwrap_or_default();
            let ready = ["pipeline_ready", "sensor_ready", "nose_ready", "etw_ready", "fim_ready", "registry_ready"]
                .iter().filter(|key| workers.get(**key).and_then(|v| v.as_bool()).unwrap_or(false)).count();
            ui.label(format!("Worker readiness: {}/6 | failure mask: {}", ready, workers.get("failure_mask").and_then(|v| v.as_u64()).unwrap_or(0)));
            let data_plane = self.runtime_snapshot.health.get("data_plane").cloned().unwrap_or_default();
            ui.label(format!("Data plane: read={} submitted={} dropped={} duplicate={} non_monotonic={}",
                data_plane.get("nose_frames_read").and_then(|v| v.as_u64()).unwrap_or(0),
                data_plane.get("nose_frames_submitted").and_then(|v| v.as_u64()).unwrap_or(0),
                data_plane.get("nose_frames_dropped").and_then(|v| v.as_u64()).unwrap_or(0),
                data_plane.get("nose_duplicate_event_ids").and_then(|v| v.as_u64()).unwrap_or(0),
                data_plane.get("nose_non_monotonic_event_ids").and_then(|v| v.as_u64()).unwrap_or(0)));
            let pep = self.runtime_snapshot.health
    .get("rust_pep")
    .cloned()
    .unwrap_or_default();

let alias = self.runtime_snapshot.health
    .get("rust_shield")
    .cloned()
    .unwrap_or_default();

let pep_state = pep
    .get("state")
    .and_then(|v| v.as_str())
    .unwrap_or("UNKNOWN");

let alias_of = alias
    .get("alias_of")
    .and_then(|v| v.as_str())
    .unwrap_or("rust_pep");

let provider_ready = self.runtime_snapshot
    .enforcement
    .get("provider_ready")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

let host_effect_capable = self.runtime_snapshot
    .enforcement
    .get("host_effect_capable")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

let prevention_gate = self.runtime_snapshot
    .enforcement
    .get("prevention_gate")
    .and_then(|v| v.as_str())
    .unwrap_or("closed");

let enforcement_mode = self.runtime_snapshot
    .enforcement
    .get("enforcement_mode")
    .and_then(|v| v.as_str())
    .unwrap_or("detection-only");

let tier3_enforcing = self.runtime_snapshot
    .enforcement
    .get("tier3_enforcing")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);

let posture_ok = prevention_gate != "closed"
    || (!tier3_enforcing && enforcement_mode.eq_ignore_ascii_case("detection-only"));

ui.label(format!(
    "Canonical authority: rust_pep | state={} | WFP provider={} | host-effect capability={}",
    pep_state,
    if provider_ready { "READY" } else { "UNAVAILABLE" },
    if host_effect_capable { "YES" } else { "NO" }
));

ui.label(format!(
    "Posture: gate={} | mode={} | tier3_enforcing={} | contract={}",
    prevention_gate,
    enforcement_mode,
    tier3_enforcing,
    if posture_ok { "OK" } else { "VIOLATION" }
));

ui.label(format!(
    "Compatibility alias: rust_shield -> {} | alias-only",
    alias_of
));

// EVT-163: the five components as concepts (from `aegisctl.py snapshot`;
// missing on older snapshots degrades to a note, never a panic).
// EVT-163: the five components are spelled out in the side panel; the
// central panel keeps one line so it stays about evidence, not identity.
if let Some(list) = self.runtime_snapshot.components.as_array() {
    let total = list.len();
    let running = list
        .iter()
        .filter(|c| {
            c.get("status")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("running"))
                .unwrap_or(false)
        })
        .count();
    muted(
        ui,
        format!("Components: {running}/{total} running (detail in the side panel)"),
    );
} else {
    muted(ui, "Components: data unavailable (snapshot predates the block)");
}
            let metrics = &self.runtime_snapshot.metrics;
            let metric_events = metrics.get("events_total").or_else(|| metrics.get("events"))
                .and_then(|v| v.as_u64()).unwrap_or(0);
            let metric_dropped = metrics.get("events_dropped").or_else(|| metrics.get("dropped"))
                .and_then(|v| v.as_u64()).unwrap_or(0);
            ui.label(format!("Runtime metrics: events={} dropped={}", metric_events, metric_dropped));
            ui.add_space(10.0);
            ui.heading("Latest Evidence");
            ui.separator();

            egui::ScrollArea::vertical().show(ui, |ui| {
                use egui_extras::Column;

                egui_extras::TableBuilder::new(ui)
                    .column(Column::exact(70.0))   // Time
                    .column(Column::exact(120.0))  // Source
                    .column(Column::remainder())   // Event
                    .column(Column::exact(80.0))   // Level
                    .column(Column::exact(70.0))   // Rule
                    .header(20.0, |mut header| {
                        header.col(|ui| { ui.strong("Time"); });
                        header.col(|ui| { ui.strong("Source"); });
                        header.col(|ui| { ui.strong("Event"); });
                        header.col(|ui| { ui.strong("Level"); });
                        header.col(|ui| { ui.strong("Rule"); });
                    })
                    .body(|mut body| {
                        // Show newest first
                        for entry in self.alerts.iter().rev() {
                            body.row(16.0, |mut row| {
                                // Timestamp (ts_ms is milliseconds since epoch)
                                row.col(|ui| {
                                    let ts = if entry.ts_ms > 0 {
                                        let secs = entry.ts_ms / 1000;
                                        let datetime = chrono::DateTime::from_timestamp(secs, 0)
                                            .unwrap_or_default();
                                        datetime.format("%H:%M:%S").to_string()
                                    } else if entry.mono_ns > 0 {
                                        format!("mono:{}", entry.mono_ns)
                                    } else {
                                        "-".to_string()
                                    };
                                    ui.label(ts);
                                });
                                // Source IP
                                row.col(|ui| {
                                    let src = if entry.src_ip.is_empty() {
                                        "-".to_string()
                                    } else {
                                        entry.src_ip.clone()
                                    };
                                    ui.label(src).on_hover_text(format!("src_port={} session_id={}", entry.src_port, entry.session_id));
                                });
                                // Event
                                row.col(|ui| {
                                    let ev = if entry.event.is_empty() {
                                        "-".to_string()
                                    } else {
                                        entry.event.clone()
                                    };
                                    ui.label(ev).on_hover_text(format!("event_key={}:{} source_event_id={} payload_len={} mono_ns={}", if entry.runtime_id.is_empty() { "legacy" } else { &entry.runtime_id }, entry.event_id, entry.source_event_id, entry.payload_len, entry.mono_ns));
                                });
                                // Level (was severity)
                                row.col(|ui| {
                                    let level = entry.level.clone();
                                    let color = if is_critical_level(&entry.level) {
                                        egui::Color32::RED
                                    } else if level.eq_ignore_ascii_case("High") || level.eq_ignore_ascii_case("high") {
                                        egui::Color32::from_rgb(255, 165, 0)
                                    } else if level.eq_ignore_ascii_case("Medium") || level.eq_ignore_ascii_case("medium") {
                                        egui::Color32::YELLOW
                                    } else {
                                        egui::Color32::from_rgb(180, 180, 180)
                                    };
                                    ui.colored_label(color, &level);
                                });
                                // Rule (was policy)
                                row.col(|ui| {
                                    let rule = if entry.rule.is_empty() {
                                        "-".to_string()
                                    } else {
                                        entry.rule.clone()
                                    };
                                    ui.label(rule).on_hover_text(format!("ruleset_version={}", entry.ruleset_version));
                                });
                            });
                        }
                    });
            });
        });

        // Request repaint for auto-refresh
        if self.auto_refresh {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}

// =====================================================================
// MAIN
// =====================================================================

fn main() -> eframe::Result<()> {
    // G32 Gate-A: --version flag. Print SEMVER + exit 0 BEFORE eframe
    // initializes so the supervisor (and tests/runtime/test_version.py)
    // can verify the binary is present and reports a parseable version.
    // Without this, `aegis_dashboard --version` opens a GUI window and
    // never exits (G30 reported TIMEOUT).
    let args: Vec<String> = std::env::args().collect();
    for arg in args.iter().skip(1) {
        if arg == "--version" || arg == "-v" || arg == "-V" {
            println!("aegis-dashboard 0.1.0");
            std::process::exit(0);
        }
    }

    let mut app = AegisDashboard::new();
    app.refresh_data();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 700.0])
            .with_min_inner_size([800.0, 500.0])
            .with_title("AEGIS NIDS -- Dashboard (Rust egui)"),
        ..Default::default()
    };

    eframe::run_native(
        "AEGIS Dashboard",
        options,
        Box::new(|_cc| Ok(Box::new(app))),
    )
}

#[cfg(test)]
mod intel_tests {
    // LEAD-VIS-001: the parsers degrade to placeholders on missing fields
    // and return None on non-XDR/queue payloads — the dashboard must
    // survive older aegisctl versions and control-pipe downtime.
    use super::{parse_queue_sources, parse_xdr_incidents};

    #[test]
    fn xdr_parser_maps_severity_and_joins_layers() {
        let raw = br#"{"incidents":[{"id":7,"entity":"v4:192.168.1.1","severity":2,
            "evidence":32,"confidence":70,"source_categories":["network","host"]}]}"#;
        let list = parse_xdr_incidents(raw).expect("parses");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].entity, "v4:192.168.1.1");
        assert_eq!(list[0].severity, "High");
        assert_eq!(list[0].layers, "network + host");
    }

    #[test]
    fn xdr_parser_rejects_non_xdr_payload() {
        assert!(parse_xdr_incidents(br#"{"advisories_total":3}"#).is_none());
        assert!(parse_xdr_incidents(b"not json").is_none());
    }

    #[test]
    fn queue_parser_reads_pushed_dropped_active() {
        let raw = br#"{"by_source":[{"name":"capture_npcap","pushed":10,"dropped":0,"active":0},
            {"name":"capture_fim","pushed":5,"dropped":2,"active":1}]}"#;
        let list = parse_queue_sources(raw).expect("parses");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "capture_npcap");
        assert_eq!(list[1].dropped, 2);
        assert_eq!(list[1].active, 1);
    }

    #[test]
    fn queue_parser_degrades_missing_fields_to_zero() {
        let raw = br#"{"by_source":[{"name":"mystery"}]}"#;
        let list = parse_queue_sources(raw).expect("parses");
        assert_eq!(list[0].pushed, 0);
        assert_eq!(list[0].dropped, 0);
    }
}
