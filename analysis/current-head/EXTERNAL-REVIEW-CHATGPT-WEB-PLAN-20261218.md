# External Review via Free ChatGPT Web — Plan & Prompt Pack (2026-12-18)

**Owner instruction (2026-12-18):** use free ChatGPT through the web link only
(no app, no paid plan, no identity disclosure), as an independent external
reviewer. The web page has limited context depth, so the review is split into
multiple unlimited rounds and **we stitch the rounds ourselves**. The project
route for the reviewer is the GitHub repository. Report back when the plan is
complete.

**Status:** PROMPT PACK PASTE-READY (2026-12-18) — every prompt below embeds
real source excerpts with file:line labels (no placeholders); one prompt per
fresh chat round. Findings from each round are logged in
`EXTERNAL-REVIEW-ROUNDS-20261218.md` and verified in-repo before any fix.

## Why this method is safe and correct

- No login/identity is required to paste a prompt into a web chat; nothing in
  the prompts identifies the operator or the host (no paths with usernames, no
  credentials, no secrets, no customer data — only source-line excerpts).
- Every external claim is treated as UNVERIFIED. We re-verify each claim
  against the actual code before acting (the F-01..F-11 round already
  established this discipline: verify-then-fix).
- The review is advisory only. Authority maps are unchanged; no external text
  can authorize host effects or contract changes.

## Why the depth problem is solved by stitching

ChatGPT web cannot read our repo deeply in one pass. Instead:

1. Each round reviews ONE surface, with the exact source excerpts pasted
   inline (self-contained — the reviewer never needs the whole repo).
2. Each round ends with a compact "state block" (findings list so far) that we
   copy and paste at the top of the next round. This is the stitching seam.
3. A final reconciliation round receives ALL findings and is asked only to
   rank, deduplicate, and identify contradictions — not to re-review.

## GitHub route

Reviewer-facing context (safe to paste; it is public):

- Repository: https://github.com/Supertee003/NIDs_Windows
- Branch: `dev/fresh-eyes-100` — draft PR #96
- Review base commit: `de2b47c` (F-01..F-11 reconciliation slice)

The reviewer does not need repo access: every prompt carries its own excerpt.
If the reviewer still wants "the repo", the GitHub link above suffices for
orientation only; claims must cite the pasted lines, not the link.

## Round plan (one prompt per fresh chat)

| Round | Surface | Prompt | Key pasted sources |
|---|---|---|---|
| W1 | Web backend | PROMPT-W1 | `app.py` route/guard/SSE sections |
| W2 | Native egui frontend | PROMPT-W2 | `aegis_dashboard/src/main.rs` excerpts |
| W3 | Terminal presenter (mouth) + aegisctl console | PROMPT-W3 | `mouth/windows_sec_monitor.rs` + `tools/aegisctl.py` excerpts |
| W4 | Control envelope + aggregator REST | PROMPT-W4 | `handler_registry.zig` envelope section + `go/aggregator/main.go` |
| W5 | Reconciliation | PROMPT-W5 | stitched findings from W1–W4 |

Each round's output format is pinned in the prompt: a findings table
(ID / severity / file:line / claim / minimal fix), max 8 findings, plus a
`STATE:` block we can carry forward. Already-fixed items from the internal
audit (F-01..F-11, FB-1..FB-6) are listed in the prompt as KNOWN so the
reviewer does not burn its budget rediscovering them.

## Stitching protocol (what we do between rounds)

1. Paste PROMPT-Wn into a fresh free chat.
2. Copy the reply's findings table + STATE block into
   `analysis/current-head/EXTERNAL-REVIEW-ROUNDS-20261218.md` (append-only log).
3. Verify each new claim against the code (`file:line`) BEFORE any fix;
   disposition each claim: CONFIRMED→FIXED / CONFIRMED→DEFERRED(with plan) /
   REJECTED(with reason).
4. Carry the STATE block + disposition summary into the next round's prompt.
5. W5 aggregates all rounds; remaining actionable items enter the backlog
   (S15 bucket or a new patch transaction per the AGENTS.md workflow).

## Success criteria

- All five rounds returned findings tables with line citations.
- Every claim has a disposition recorded in the rounds log.
- No claim was acted on without in-repo verification.
- A closing report back to the owner summarizes confirmed findings, fixes,
  and residuals — like the F-01..F-11 reconciliation table.

---

## PROMPT-W1 — web backend (`app.py`) — PASTE-READY

```
You are an independent senior reviewer. Review ONLY the design/quality of the
Python (Flask) web-backend excerpts below from an open-source Windows NIDS
project (https://github.com/Supertee003/NIDs_Windows, branch
dev/fresh-eyes-100, review base commit de2b47c). Do not review anything not
pasted. Do not request files. Every claim must cite the pasted file:line label.

Output format (mandatory):
1) A findings table: ID | SEVERITY (HIGH/MED/LOW) | file:line | claim | minimal fix. Max 8 rows.
2) STATE: a 3-6 line summary of what was reviewed and what remains, that I can paste into a follow-up chat.

Known/already-fixed (do NOT report): kpi() sub-escaped (FB-1); snapshot cache
single-flight re-check under lock; CSRF checks (custom header + Origin +
Sec-Fetch-Site + strict JSON); SSE per-tick failure tolerance + retry
directive; loopback-only bind (T1-NET-019); admin gate on mutations;
confirm:true echo required before rule writes (RULES-WRITE-001).

--- BEGIN app.py:61-134 (CSRF mutation guards) ---
# CSRF-ORIGIN-001 (issue #65): every state-changing request must prove it came
# from this console, not from another page the operator happens to have open.
# The console binds to loopback, so a hostile page can reach it; the browser
# will not attach the custom header below to a cross-origin request without a
# preflight the console never approves, and the Origin / Sec-Fetch-Site checks
# reject a replay that already carries the header.
CONSOLE_HEADER = "X-Aegis-Console"
CONSOLE_HEADER_VALUE = "1"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _host_only(value: str) -> str:
    """Host[:port] of a URL or bare host, lower-cased."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.lstrip("/")
    return text.split("/", 1)[0].lower()


def _mutation_refusal() -> dict[str, Any] | None:
    """Refuse a state-changing request that the console did not send."""
    if request.headers.get(CONSOLE_HEADER) != CONSOLE_HEADER_VALUE:
        return {
            "ok": False,
            "error": "console_header_required",
            "message": (
                f"state-changing console requests must carry {CONSOLE_HEADER}: "
                f"{CONSOLE_HEADER_VALUE}; use the dashboard UI or aegisctl"
            ),
        }
    origin = request.headers.get("Origin")
    if origin and _host_only(origin) != _host_only(request.host):
        return {
            "ok": False,
            "error": "cross_origin_rejected",
            "message": f"Origin {origin!r} is not this console ({request.host})",
        }
    site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site and site not in {"same-origin", "none"}:
        return {
            "ok": False,
            "error": "cross_site_rejected",
            "message": f"Sec-Fetch-Site {site!r} is not same-origin",
        }
    if request.content_length and not (request.content_type or "").split(";")[0].strip().lower() == "application/json":
        return {
            "ok": False,
            "error": "strict_json_required",
            "message": "state-changing console requests must send application/json",
        }
    return None


@app.before_request
def _guard_state_changing_requests():
    if request.method in SAFE_METHODS:
        return None
    refusal = _mutation_refusal()
    if refusal is None:
        return None
    return jsonify(refusal), 403
--- END app.py:61-134 ---

--- BEGIN app.py:817-845 (snapshot cache) ---
def _reset_snapshot_cache() -> None:
    """Drop all web-side caches.

    Test/lab hook: the suite drives snapshot() with per-test mocks and must
    see each mock's fresh doc, never the previous test's cached one. The
    live server never calls this; polling is exactly what the cache serves.
    """
    _snapshot_cache["at"] = 0.0
    _snapshot_cache["doc"] = None
    _forensic_cache["at"] = 0.0
    _forensic_cache["doc"] = None
    _kernel_feed_cache["at"] = 0.0
    _kernel_feed_cache["doc"] = None


def snapshot() -> dict[str, Any]:
    cached = _snapshot_cache
    if cached["doc"] is not None and time.time() - cached["at"] < _SNAPSHOT_TTL_S:
        return cached["doc"]
    with _SNAPSHOT_LOCK:
        # Re-check under the lock: another thread may have just built it.
        if cached["doc"] is not None and time.time() - cached["at"] < _SNAPSHOT_TTL_S:
            return cached["doc"]
        doc = _build_snapshot()
        cached["at"] = time.time()  # completion time: a slow build must not
        cached["doc"] = doc         # instantly age past its own TTL
        return doc
--- END app.py:817-845 ---

--- BEGIN app.py:1986-2032 (mutation route + error shapes) ---
@app.post("/api/rules/mutate")
def api_rules_mutate():
    body = request.get_json(silent=True) or {}
    op = str(body.get("op", "")).lower()
    if op not in {"add", "update", "delete"}:
        return jsonify({"ok": False, "error": "bad_op", "message": "op must be add, update or delete"}), 400
    rule_in = body.get("rule") if isinstance(body.get("rule"), dict) else {}
    rule_id = str(body.get("id") or rule_in.get("rule_id") or "").strip()
    if not rule_id:
        return jsonify({"ok": False, "error": "missing_id", "message": "rule_id is required"}), 400
    # RULES-WRITE-001: a rules change is never a single click. The browser
    # must echo confirm:true after showing the operator what will change.
    if body.get("confirm") is not True:
        return jsonify(
            {
                "ok": False,
                "error": "confirmation_required",
                "message": "send confirm: true once the change has been reviewed",
            }
        ), 400
    refusal = _admin_gate(f"aegisctl rules {op} --id {rule_id}")
    if refusal is not None:
        return jsonify(refusal), 403
    args = ["rules", op, "--id", rule_id]
    if op != "delete":
        rule = _clean_rule(rule_in)
        rule["rule_id"] = rule_id
        if not rule.get("name"):
            return jsonify({"ok": False, "error": "missing_name", "message": "a rule needs a name"}), 400
        args += ["--rule-json", json.dumps(rule, ensure_ascii=False)]
    result = _run_cli(args)
    reload_result = _run_cli(["rules", "reload"]) if result.get("ok") else None
    payload = {
        "schema": "aegis.rules.mutation.v1",
        "op": op,
        "rule_id": rule_id,
        "result": result,
        "reload": reload_result,
    }
    return jsonify(payload), (200 if result.get("ok") else 409)
--- END app.py:1986-2032 ---

--- BEGIN app.py:2100-2191 (read routes + SSE + server main) ---
@app.get("/api/status")
def api_status():
    # Compatibility endpoint; it intentionally exposes the same snapshot.
    return jsonify(snapshot())


@app.get("/api/incidents")
def api_incidents():
    data = snapshot()
    return jsonify({"schema": "aegis.incidents.v1", "incidents": data["incidents"]})


@app.get("/api/receipt")
def api_receipt():
    return jsonify({"available": False, "reason": "receipts are returned by enforcement.verify only"}), 404


@app.get("/health")
def health():
    data = snapshot()["health"]
    return jsonify(data), (200 if data.get("state") in {"RUNNING", "READY"} else 503)


@app.get("/rules")
def rules():
    return jsonify({"nids_rules": snapshot()["rules"]})


@app.get("/stream")
def stream():
    return Response(
        _sse_events(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


SSE_RETRY_MS = 3000
SSE_TICK_S = 3


def _sse_events(interval_s: float = SSE_TICK_S) -> Iterator[str]:
    """Yield one authoritative snapshot per tick (FE-SSE-090).

    Two failure modes closed here, both previously silent:

    * Client disconnect: the generator previously had no explicit
      handling, so a dead socket kept rendering full snapshots on
      every tick until garbage collection. GeneratorExit now ends
      the stream immediately (it must never yield after that).
    * Snapshot failure: one failed control query previously killed
      the whole stream (the exception propagated and the EventSource
      reconnected into another failure). A failed tick now emits an
      error event and the stream continues on the next tick.

    The stream stays read-only and bounded per message: every message
    is a complete snapshot, never a locally invented event.
    """
    yield f": connected\nretry: {SSE_RETRY_MS}\n\n"
    try:
        while True:
            try:
                payload = json.dumps(snapshot(), separators=(",", ":"))
            except Exception as exc:  # one bad tick must not kill the stream
                payload = json.dumps(
                    {
                        "schema": "aegis.operator.snapshot.v1",
                        "error": "snapshot_failed",
                        "detail": str(exc)[:200],
                    }
                )
            yield f"data: {payload}\n\n"
            time.sleep(interval_s)
    except GeneratorExit:
        return


@app.get("/health/check")
def health_check():
    data = snapshot()["health"]
    healthy = data.get("state") in {"RUNNING", "READY"} and not data.get("degraded", True)
    return ("healthy", 200) if healthy else ("degraded", 503)


if __name__ == "__main__":
    import os
    # T1-NET-019: loopback only. This console exposes detection logic
    # (Rules.json) and log contents; it must never listen on LAN interfaces.
    # threaded=True: one slow snapshot (forensics.verify) must never block
    # the static index, the SSE stream, or other clients -- the launcher's
    # readiness probe and the browser page share this server.
    app.run(host="127.0.0.1", port=int(os.environ.get("DASHBOARD_PORT", "5000")), debug=False, threaded=True)
--- END app.py:2100-2191 ---
```

## PROMPT-W2 — native egui dashboard (`aegis_dashboard/src/main.rs`) — PASTE-READY

```
You are an independent senior reviewer. Review ONLY the Rust (egui) native
dashboard excerpts below from the same project (branch dev/fresh-eyes-100,
review base commit de2b47c). Do not review anything not pasted. Every claim
must cite the pasted file:line label.

Output format: findings table (ID | SEVERITY | file:line | claim | minimal
fix), max 8 rows; then STATE: 3-6 lines I can paste forward.

Known/already-fixed (do NOT report): sensor commands on background threads
with mpsc try_recv; CREATE_NO_WINDOW spawn flags (0x08000000); 256 KB tail
window instead of full-file reads (F3); daemon-health-wins DEFCON resolution
(FE-DEF-095b).

--- BEGIN main.rs:604-695 (background sensor commands) ---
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
--- END main.rs:604-695 ---

--- BEGIN main.rs:840-877 (alert log tail ingest) ---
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
--- END main.rs:840-877 ---

--- BEGIN main.rs:925-942 (update() polling cadence) ---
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
--- END main.rs:925-942 ---
```

## PROMPT-W3 — mouth presenter + aegisctl console (`mouth/windows_sec_monitor.rs` + `tools/aegisctl.py`) — PASTE-READY

```
You are an independent senior reviewer. Review ONLY the terminal-presenter
Rust excerpts and the Python CLI console excerpts below from the same project
(branch dev/fresh-eyes-100, review base commit de2b47c). Do not review
anything not pasted. Every claim must cite the pasted file:line label.

Output format: findings table (ID | SEVERITY | file:line | claim | minimal
fix), max 8 rows; then STATE: 3-6 lines.

Known/already-fixed (do NOT report): extract_json_field is now an escape-aware
path-aware scanner (top-level + data.* fields, F-08); unescape_json_string
handles standard escapes and \uXXXX; refusal naming its cause (CTRL-REFUSAL-001);
alert scan restart-after-probe and runtime-id pinning (ALERT-SCAN-001).

--- BEGIN mouth/windows_sec_monitor.rs:768-915 (std-only JSON field scanner) ---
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
                let hex: String = chars.by_ref().take(4).collect();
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
    if s.starts_with("true") {
        return Some("true".to_string());
    }
    if s.starts_with("false") {
        return Some("false".to_string());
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
    let bytes = line.as_bytes();
    let mut depth: i32 = 0;
    let mut path: Vec<Option<String>> = Vec::new();
    let mut i = 0usize;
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
                            return parse_json_value_top(&line[k..]);
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}
--- END mouth/windows_sec_monitor.rs:768-915 ---

--- BEGIN tools/aegisctl.py:469-499 (control-query printing + refusal shape) ---
def _print_control_query(command: str, as_json: bool = True, payload: dict | None = None) -> int:
    """Print a read-only control-plane response as formatted JSON."""
    if not CONTROL_API_AVAILABLE:
        print("\nControl API not available")
        return 4
    import json
    result = query_control(command, payload=payload)
    if result is None:
        # CTRL-REFUSAL-001: a refusal must name its cause. "Control query
        # failed" was printed for AUTH_DENIED, NOT_FOUND and a dead daemon
        # alike, which sends an operator to the wrong problem.
        refusal = last_control_response(command)
        if refusal is not None and refusal.get("ok") is False:
            data = refusal.get("data")
            reason = data.get("message") if isinstance(data, dict) else (str(data) if data else None)
            print(json.dumps({
                "available": False,
                "command": command,
                "code": refusal.get("code"),
                "state": refusal.get("state"),
                "reason": reason,
                "audit_id": refusal.get("audit_id"),
            }, sort_keys=True))
            return 3
        print(f"\nControl query failed: {command} (daemon unreachable or pipe contention)")
        return 3
    print(json.dumps(result, indent=2 if as_json else None, sort_keys=True))
    return 0
--- END tools/aegisctl.py:469-499 ---

--- BEGIN tools/aegisctl.py:700-793 (snapshot document builder) ---
def cmd_snapshot(args) -> int:
    """Emit one authoritative daemon snapshot for dashboards and automation."""
    if not CONTROL_API_AVAILABLE:
        print(json.dumps({
            "available": False,
            "reason": "control_api_unavailable",
        }, sort_keys=True))
        return 4

    try:
        health = get_health_payload()
        metrics = query_control("metrics.snapshot")
        forensic = query_control("forensics.verify")
        enforcement = query_control("enforcement.status")
    except Exception as exc:
        print(json.dumps({
            "available": False,
            "reason": "control_query_exception",
            "error": str(exc),
        }, sort_keys=True))
        return 3

    if any(value is None for value in (
        health, metrics, forensic, enforcement
    )):
        print(json.dumps({
            "available": False,
            "reason": "control_query_failed",
            "health": health,
            "metrics": metrics,
            "forensic": forensic,
            "enforcement": enforcement,
        }, sort_keys=True))
        return 3

    enforcement = dict(enforcement)
    enforcement.setdefault("host_effect_confirmed", False)

    try:
        authority_held = bool(verify_authority_invariant())
    except Exception:
        authority_held = False

    gate = str(
        enforcement.get("prevention_gate", "closed")
    ).lower()

    operator = project_operator_state(health, enforcement)
    try:
        # EVT-163: the five components as concepts for native dashboards.
        # Fast path only (health-derived + path checks): the GUI polls this
        # every 30s, so no process probes here -- see `aegisctl components`.
        components = components_status(health if isinstance(health, dict) else {})
    except Exception:
        components = []
    document = {
        "available": True,
        "health": health,
        "metrics": metrics,
        "forensic": forensic,
        "enforcement": enforcement,
        "components": components,
        "authority": {
            "canonical": health.get(
                "canonical_detection_policy_authority",
                "none",
            ),
            "model": health.get(
                "authority_model",
                "DETECTION_ONLY_NO_HOST_EFFECT",
            ),
            "invariant": "HELD" if authority_held else "VIOLATED",
        },
        "operator": operator,
        "presentation": {
            "mode": (
                "CONTRACT_VIOLATION"
                if operator["contract_errors"]
                else "CONTROLLED_ENFORCEMENT"
                if gate == "open"
                else "OBSERVE_ONLY"
            ),
            "host_effect": (
                "CONFIRMED"
                if enforcement.get("host_effect_confirmed") is True and not operator["contract_errors"]
                else "NOT_PROVEN"
            ),
            "contract_errors": operator["contract_errors"],
        },
    }

    print(json.dumps(document, sort_keys=True))
    return 0
--- END tools/aegisctl.py:700-793 ---

Context you may assume (not pasted, do not review): _scan_ring_alerts pages
the forensic ring via forensics.list with limit/after cursors, pins the
daemon runtime_id across pages, and fails closed when the ring restarts
mid-scan (ALERT-SCAN-001).
```

## PROMPT-W4 — control envelope + aggregator REST (`src/control/handler_registry.zig` + `go/aggregator`) — PASTE-READY

```
You are an independent senior reviewer. Review ONLY the Zig control-plane
envelope code and the Go aggregator REST/ingest code below from the same
project (branch dev/fresh-eyes-100, review base commit de2b47c). Do not
review anything not pasted. Every claim must cite the pasted file:line label.

Output format: findings table (ID | SEVERITY | file:line | claim | minimal
fix), max 8 rows; then STATE: 3-6 lines.

Known/already-fixed (do NOT report): errorEnvelope uses encodeJsonString +
parse-validate (F-03); request_id is a validated 32-hex echo
(client_request_id), nonce is the single replay key; audit uses
ctx.failure_code; registerHandler capacity assert; aggregator
GetAll/GetByHash/GetCritical return copies under lock; REST GET-only guards +
JSON 404/405 + buffered writeJSON (F-07); collector consumes only
newline-terminated lines with rotation reset (F-01); loopback-only bind
(T1-NET-019); retired purge endpoint returns 410.

--- BEGIN src/control/handler_registry.zig:71-179 (envelopes + pipe write) ---
fn successEnvelope(a: std.mem.Allocator, data: []const u8, request_id: u64, client_request_id: ?[]const u8) ![]u8 {
    var data_parsed = std.json.parseFromSlice(std.json.Value, a, data, .{}) catch |err| {
        std.log.err("control health payload JSON validation failed: bytes={d} error={} payload={s}", .{ data.len, err, data });
        return err;
    };
    data_parsed.deinit();
    var out = std.ArrayList(u8).init(a);
    var writer = out.writer();
    try writer.writeAll("{\"ok\":true,\"code\":\"OK\",\"state\":\"OK\",\"data\":");
    try writer.writeAll(data);
    try writer.print(",\"audit_id\":{}", .{request_id});
    if (client_request_id) |cid| {
        try writer.writeAll(",\"client_request_id\":");
        try std.json.stringify(cid, .{}, writer);
    }
    try writer.writeByte('}');
    const result = try out.toOwnedSlice();
    var parsed = std.json.parseFromSlice(std.json.Value, a, result, .{}) catch |err| {
        std.log.err("control success envelope JSON validation failed: bytes={d} error={} response={s}", .{
            result.len,
            err,
            result,
        });
        a.free(result);
        return err;
    };
    parsed.deinit();
    return result;
}

fn errorEnvelope(a: std.mem.Allocator, code: []const u8, state_str: []const u8, message: []const u8, request_id: u64, client_request_id: ?[]const u8) ![]u8 {
    // F-03: serialize every string field with std.json.stringify (escaped)
    // and parse-validate the result, mirroring successEnvelope. The old
    // raw concatenation produced invalid JSON for any message containing
    // quotes/backslashes/control chars - latent while all messages were
    // static literals, one dynamic message away from breaking clients.
    var out = std.ArrayList(u8).init(a);
    var writer = out.writer();
    try writer.writeAll("{\"ok\":false,\"code\":");
    try std.json.encodeJsonString(code, .{}, writer);
    try writer.writeAll(",\"state\":");
    try std.json.encodeJsonString(state_str, .{}, writer);
    try writer.writeAll(",\"data\":{\"message\":");
    try std.json.encodeJsonString(message, .{}, writer);
    try writer.print("}},\"audit_id\":{}", .{request_id});
    if (client_request_id) |cid| {
        try writer.writeAll(",\"client_request_id\":");
        try std.json.stringify(cid, .{}, writer);
    }
    try writer.writeByte('}');
    const result = try out.toOwnedSlice();
    var parsed = std.json.parseFromSlice(std.json.Value, a, result, .{}) catch |err| {
        std.log.err("control error envelope validation failed: bytes={d} error={}", .{ result.len, err });
        a.free(result);
        return err;
    };
    parsed.deinit();
    return result;
}

/// Write a complete response to the byte-mode named pipe.  A single Win32
/// WriteFile call is not a framing guarantee and may write fewer bytes than
/// requested.  The old code ignored both the byte count and the error, which
/// allowed a valid 2 KB health payload to be observed by the client as an
/// unrelated short error response.
fn writePipeResponse(pipe: std.os.windows.HANDLE, response: []const u8) bool {
    var offset: usize = 0;
    while (offset < response.len) {
        const written = std.os.windows.WriteFile(pipe, response[offset..], null) catch |err| {
            std.log.err("control response WriteFile failed: offset={d} total={d} error={}", .{
                offset,
                response.len,
                err,
            });
            return false;
        };
        if (written == 0) {
            std.log.err("control response WriteFile made no progress: offset={d} total={d}", .{
                offset,
                response.len,
            });
            return false;
        }
        offset += written;
    }
    const prefix_len = @min(response.len, 96);
    std.log.info("control response written: bytes={d} prefix={s}", .{ offset, response[0..prefix_len] });
    return true;
}

// ============================================================
// Handler Registry
// ============================================================

const HandlerEntry = struct {
    command: protocol.Command,
    handler: HandlerFn,
};

var g_handlers: [64]HandlerEntry = undefined;
pub var g_handler_count: usize = 0;

pub fn registerHandler(cmd: protocol.Command, handler: HandlerFn) void {
    std.debug.assert(g_handler_count < g_handlers.len);
    g_handlers[g_handler_count] = .{ .command = cmd, .handler = handler };
    g_handler_count += 1;
}
--- END src/control/handler_registry.zig:71-179 ---

--- BEGIN go/aggregator/main.go:90-141 (REST handlers) ---
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	// F-07: unknown /api/* paths are JSON 404s, not the HTML index with 200.
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, `<html><body>
<h1>AEGIS NIDS Alert Aggregator</h1>
<ul>
<li><a href="/api/alerts">/api/alerts</a> - All alerts</li>
<li><a href="/api/alerts/critical">/api/alerts/critical</a> - Critical alerts only</li>
<li><a href="/api/sessions">/api/sessions</a> - Top sessions</li>
<li><a href="/api/stats">/api/stats</a> - Statistics</li>
<li><a href="/api/health">/api/health</a> - Health check</li>
</ul>
</body></html>`)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if !requireGet(w, r) {
		return
	}
	alerts := s.aggregator.GetAll()
	writeJSON(w, alerts)
}

func (s *Server) handleCriticalAlerts(w http.ResponseWriter, r *http.Request) {
	if !requireGet(w, r) {
		return
	}
	alerts := s.aggregator.GetCritical()
	writeJSON(w, alerts)
}

func (s *Server) handleAlertByHash(w http.ResponseWriter, r *http.Request) {
	if !requireGet(w, r) {
		return
	}
	hash := r.URL.Path[len("/api/alerts/"):]
	if hash == "" {
		http.Error(w, "Hash required", http.StatusBadRequest)
		return
	}
	alert := s.aggregator.GetByHash(hash)
	if alert == nil {
		http.Error(w, "Alert not found", http.StatusNotFound)
		return
	}
	writeJSON(w, alert)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	if !requireGet(w, r) {
		return
	}
	sessions := s.correlator.GetTopSessions(20)
	writeJSON(w, sessions)
}

func (s *Server) handleSessionByID(w http.ResponseWriter, r *http.Request) {
	if !requireGet(w, r) {
		return
	}
	idStr := r.URL.Path[len("/api/sessions/"):]
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	if s.correlator.GetSession(id) == nil {
		writeJSONError(w, http.StatusNotFound, "session not found")
		return
	}
	timeline := s.correlator.FormatTimeline(id)
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w, timeline)
}
--- END go/aggregator/main.go:90-180 ---

--- BEGIN go/aggregator/main.go:233-278 (helpers + write shape) ---
func (s *Server) handlePurge(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "purge API retired; retention is managed internally", http.StatusGone)
}

// apiAddr builds the aggregator listen address. Loopback only (T1-NET-019):
// the documented contract is 127.0.0.1:9200 (COMPONENT_MATRIX.md,
// Operator Manual) and every in-tree client (scripts/aegis_api.py,
// tools/aegisctl/client.py AegisAPI, README curl examples) uses loopback.
// Binding all interfaces would expose alert data to the LAN without
// authentication, so bare ":port" is never constructed. The purge endpoint
// is separately retired because loopback does not authenticate local callers.
func apiAddr(apiPort int) string {
	return fmt.Sprintf("127.0.0.1:%d", apiPort)
}

// writeJSON writes a JSON response
// writeJSONError emits a structured JSON error (F-07 subset): one shape for
// every aggregator REST failure instead of bare text with assorted statuses.
func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// requireGet guards read-only routes (F-07): anything but GET is 405 JSON.
func requireGet(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	// Buffer first (F-07): a marshal failure must not half-write a 200
	// body before the 500 text lands.
	payload, err := json.Marshal(data)
	if err != nil {
		http.Error(w, "Failed to encode JSON", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(payload)
}
--- END go/aggregator/main.go:233-278 ---

--- BEGIN go/aggregator/collector.go:138-206 (tail ingest) ---
// readNewLines reads all new lines from the current offset
func (c *Collector) readNewLines() {
	c.mu.Lock()
	defer c.mu.Unlock()

	file, err := os.Open(c.filePath)
	if err != nil {
		return
	}
	defer file.Close()

	_, err = file.Seek(c.offset, 0)
	if err != nil {
		return
	}

	// F-01: consume only newline-terminated records and advance the offset
	// by complete-line bytes only. A watcher event firing mid-write yields
	// a partial tail with no '\n'; the old scanner path consumed it, failed
	// Unmarshal, and then jumped the offset to EOF, permanently losing the
	// completed line. Rotation/truncation (size < offset) restarts at 0.
	if info, err := file.Stat(); err == nil && info.Size() < c.offset {
		c.offset = 0
	}
	if _, err := file.Seek(c.offset, 0); err != nil {
		return
	}
	reader := bufio.NewReaderSize(file, 1024*1024)
	for {
		chunk, readErr := reader.ReadBytes('\n')
		if len(chunk) == 0 || chunk[len(chunk)-1] != '\n' {
			break // partial tail or EOF: leave offset for the next poll
		}
		line := chunk[:len(chunk)-1]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		c.offset += int64(len(chunk))
		if len(line) > 0 {
			var entry LogEntry
			if err := json.Unmarshal(line, &entry); err != nil {
				c.parseErrors.Add(1) // surfaced as counters.errors in /api/health
			} else {
				// Convert to Alert and add to aggregator
				alert := &Alert{
					Timestamp:  entry.TimestampMs,
					MonoNs:     entry.MonoNs,
					Level:      entry.Level,
					Event:      entry.Event,
					Rule:       entry.Rule,
					SrcIP:      entry.SrcIP,
					SrcPort:    entry.SrcPort,
					SessionID:  entry.SessionID,
					RulesetVer: entry.RulesetVer,
					PayloadLen: entry.PayloadLen,
					Source:     "zig",
				}
				c.aggregator.AddAlert(alert)
				c.ingested.Add(1)
				c.lastIngestMs.Store(time.Now().UnixMilli())
				// Log critical alerts to console
				if alert.Level == "critical" {
					fmt.Printf("[CRITICAL] %s: rule=%s src_ip=%s session=%d\n",
						alert.Event, alert.Rule, alert.SrcIP, alert.SessionID)
				}
			}
		}
		if readErr != nil {
			break
		}
	}
}
--- END go/aggregator/collector.go:138-206 ---
```

## PROMPT-W5 — reconciliation (final round) — READY (needs W1–W4 outputs)

No excerpts needed for W5: it receives the four stitched findings tables from
the rounds log (`EXTERNAL-REVIEW-ROUNDS-20261218.md`), each entry annotated
with its disposition (CONFIRMED→FIXED / CONFIRMED→DEFERRED / REJECTED).

```
You are the reconciliation reviewer. Below are the stitched findings from four
independent review rounds of the same project. Do NOT review code. Deduplicate
overlapping findings, flag contradictions, rank the remaining UNRESOLVED items
by risk, and output: (1) a merged findings table with a FINAL ID, (2) a one-
paragraph verdict on the overall design quality, (3) STATE: 3 lines summarizing
what future review rounds should cover next.

--- BEGIN stitched findings ---
(paste the four findings tables from W1-W4 with their dispositions)
--- END ---
```
