"""
AEGIS BRAIN — Tier-2 Deep Inspection Engine (Python)
====================================================
UDP listener on 127.0.0.1:9999 receives suspicious packets from Zig Core.
Runs regex-based deep inspection against compiled rule patterns.

T8 (Step 26) ADVISORY-ONLY: This brain is now advisory + request-only.
It does NOT directly execute enforcement. Privileged actions are
requested through `request_enforcement_via_pep` (aegisctl -> IPC ->
dispatcher -> rust_pep_integration -> aegis_pep_evaluate in the Rust
PEP). The Rust PEP is the final security authority (ADR-0001). The
brain never invokes netsh, iptables, the C++ Bridge block_ip, or
directly mutates WFP. See `apply_firewall_block` below.

3-Layer Architecture:
  - NETWORK layer: TCP/WFP captured packets (source: L7, L4, L3)
  - KERNEL_FILE layer: Minifilter filesystem events (source: L7_PIPE, KERNEL_FILE)
  - KERNEL_PROCESS layer: Process create/exit events (source: KERNEL_PROCESS)
  - PIPE_MONITOR layer: Named Pipe events (source: L2_PIPE)

Bridge Integration (Phase 1, T3-BRIDGE-026b):
  - Import brain.cython.bridge_ipc first (Cython C edge), fall back to the
    aegis_bridge_ctypes shim (which delegates to Cython when built)
  - Push Tier-2 match results to Bridge (for Dashboard)
  - Use Bridge DEFCON level for IPS policy decisions
  - Pop events from Bridge queue for cross-subsystem communication
"""

import hashlib
import hmac
import json, os, socket, re, sys, time
from datetime import datetime

# Advisory enrichment seam — imported defensively: the runtime may execute
# this file as a script from brain/ (no package root on sys.path), same
# constraint the bridge import below handles. Disabled = empty enrichment.
try:
    from brain.advisory_enrichment import AdvisoryEnricher, enrichment_from_configs
except ImportError:
    try:
        from advisory_enrichment import AdvisoryEnricher, enrichment_from_configs
    except ImportError:
        class AdvisoryEnricher:  # type: ignore[no-redef]
            """No-op fallback so a packaging problem can never stop detection."""
            def observe_event(self, *a, **k):
                return None
            def enrich(self, *a, **k):
                return {}
        def enrichment_from_configs(enricher, configs_dir):
            return 0
ENRICHER = AdvisoryEnricher()  # replaced in main(); module-level for testability

# Reconfigure stdout/stderr to UTF-8 on Windows so we can print Unicode
# box-drawing characters (used in the banner below) without crashing on
# consoles that default to cp1252. On Python 3.7+ this is safe; on older
# Python the reconfigure call is a no-op (AttributeError is caught).
# This is required for the runtime contract: every component MUST be able
# to print its banner without raising UnicodeEncodeError. See
# docs/runtime/RUNTIME_CONTRACT.md §8 (logging contract) and the Gate-A
# conformance checklist in §9.
for _stream_name in ("stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if _stream is None:
        continue
    _reconfigure = getattr(_stream, "reconfigure", None)
    if _reconfigure is None:
        # Python < 3.7 or a custom stream without reconfigure(); fall back
        # to wrapping with a utf-8 writer.
        import io
        setattr(sys, _stream_name, io.TextIOWrapper(
            _stream.buffer, encoding="utf-8", errors="replace", line_buffering=True,
        ))
    else:
        try:
            _reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass  # best-effort; if it fails we fall through to errors="replace"

# Gate-A version probes must not import optional native bridge/Cython modules.
# Some of those modules alter process streams during initialization, which can
# make subprocess capture return no stdout for an otherwise valid version call.
# Only honour --version / -V as the sole intent; -v is also used by pytest and
# other test runners so it must not trigger a version exit at import time.
if "--version" in sys.argv or "-V" in sys.argv:
    print("AEGIS BRAIN 2.0.0")
    sys.exit(0)

# 🔗 C++ IPC Bridge — เชื่อม Brain ↔ Bridge ↔ Dashboard
# NOTE: the canonical binding lives in bridge/aegis_bridge_ctypes.py (single
# authority; the old shared/ duplicate was removed T3-BRIDGE-026c).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bridge"))
# T5b: also expose the repo root so `from brain.cython import ...` works
# when the brain is launched directly via `python brain/windows_brain.py`.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
try:
    from brain.detection_scan import scan_to_detection_result
except ImportError:
    scan_to_detection_result = None
# T3-BRIDGE-026b: Cython first (standing rule: Python->C via Cython),
# ctypes shim second (it delegates to Cython itself when the .pyd exists),
# standalone last. Exactly one edge is ever active; BRIDGE_VIA names it.
try:
    from brain.cython import bridge_ipc as bridge
    BRIDGE_AVAILABLE = True
    BRIDGE_VIA = "cython"
except ImportError:
    try:
        import aegis_bridge_ctypes as bridge
        BRIDGE_AVAILABLE = True
        BRIDGE_VIA = getattr(bridge, "BRIDGE_VIA", "ctypes")
    except ImportError:
        print("[AEGIS BRAIN] Warning: no bridge binding found — running without Bridge")
        BRIDGE_AVAILABLE = False
        BRIDGE_VIA = "none"

# G27 Gate-A: Runtime counters for the HEALTH probe response.
# These counters are populated by the main event loop and read by the
# HEALTH handler so the supervisor can verify the brain is processing
# events (not just running).
IN_EVENT_COUNT  = 0
OUT_EVENT_COUNT = 0
ERROR_COUNT     = 0
DROPPED_COUNT   = 0
# RB-017: a failed return-path send used to be invisible -- HEALTH showed
# out_events 0 whether the brain had nothing to say or could not say it.
PIPE_FAIL_COUNT = 0
# RB-017: "dropped" alone cannot tell an operator which gate fired, so the
# HEALTH probe could show 98% loss with no cause. Count by reason.
DROP_REASONS = {"bad_mac": 0, "no_mac": 0, "bad_version": 0, "malformed": 0,
                "log_throttle": 0, "log_size_cap": 0}
# CONTRACT-11 v2: the Brain finding wire carries an explicit version field.
# A payload without "v" is the legacy v1 form and stays accepted during the
# migration; any other declared version is refused before parse of fields.
BRAIN_WIRE_VERSION = 2
WIRE_VERSIONS = {"v2": 0, "v1_legacy": 0}
# BRAIN-LOG-ROTATE-001: the hard ceiling used to shed every append once
# logs/anomalous.json reached ANOMALOUS_MAX_BYTES (measured 2026-12-08 on this
# host: 128 MB, last write 2026-11-09, 48,501 shed findings, out_events 0 — the
# Tier-2 lane was blind for a month). A capped file is now rotated instead, so
# the ceiling bounds disk use without ending ingestion. 0 restores the old
# shed-only behaviour for a host that cannot rotate.
ANOMALOUS_BACKUPS = int(os.environ.get("AEGIS_ANOMALOUS_BACKUPS", "3") or 0)
ANOMALY_LOG_ROTATIONS = 0
LAST_EVENT_TS   = 0.0
BRAIN_START_MS  = int(time.time() * 1000)

# B2-AUTH-076: shared-secret auth for the UDP brain loop. Any local
# process can send to 127.0.0.1:9999, so an unauthenticated "TIER-1
# VERIFIED" offer would reach the block-request path. When
# AEGIS_BRAIN_SECRET is set here and on the daemon, offers must arrive
# as b"<64 hex HMAC-SHA256>.<json body>" (MAC over the exact body
# bytes); the daemon attaches it in bridge_init.formatBrainWire.
# Fail-closed matrix (HEALTH probe stays open by design — liveness
# only, no enforcement action, asserted by test_error_counter.py):
#   mac+secret+valid   -> accept | mac+secret+bad      -> drop+count
#   mac, no secret     -> strip+accept (migration)     | no mac+secret -> drop+count (non-HEALTH)
#   no mac, no secret  -> accept (legacy wire)
# Rotation = restart daemon + brain with the new value. The secret is
# never logged. Pure helpers below (unit-tested, no sockets).
BRAIN_MAC_LEN = 64
_HEXDIGITS = frozenset(b"0123456789abcdefABCDEF")


def _brain_secret() -> bytes | None:
    raw = os.environ.get("AEGIS_BRAIN_SECRET", "")
    return raw.encode("utf-8") if raw else None


def split_brain_envelope(raw: bytes) -> tuple[bytes | None, bytes]:
    """Split b"<hex>.<body>" into (mac, body); legacy wire -> (None, raw).

    Never raises: short, empty, or malformed input is legacy by default
    (the fail-closed drop decision belongs to the caller, which knows
    whether a secret is configured).
    """
    try:
        if len(raw) > BRAIN_MAC_LEN and raw[BRAIN_MAC_LEN:BRAIN_MAC_LEN + 1] == b".":
            prefix = raw[:BRAIN_MAC_LEN]
            if all(c in _HEXDIGITS for c in prefix):
                return prefix, raw[BRAIN_MAC_LEN + 1:]
    except Exception:
        pass
    return None, raw


def wire_version_disposition(doc) -> str:
    """CONTRACT-11 v2 negotiation for one inbound Brain message.

    Returns "v2", "v1_legacy", "bad_version" or "malformed". Never raises.
    A missing version is legacy v1 (compatibility), an explicit non-integer
    or unknown integer is refused (fail-closed), and a non-object document
    cannot be a message.
    """
    if not isinstance(doc, dict):
        return "malformed"
    version = doc.get("v", 1)
    if isinstance(version, bool) or not isinstance(version, int):
        return "bad_version"
    if version == BRAIN_WIRE_VERSION:
        return "v2"
    if version == 1:
        return "v1_legacy"
    return "bad_version"


def verify_brain_mac(body: bytes, mac_hex: bytes, secret: bytes) -> bool:
    """Constant-time check of the envelope MAC. Never raises."""
    try:
        expected = hmac.new(secret, body, hashlib.sha256).hexdigest().encode("ascii")
        return hmac.compare_digest(expected, mac_hex.lower())
    except Exception:
        return False


_AUTH_WARNED: set[str] = set()


def _auth_warn_once(key: str, text: str) -> None:
    if key not in _AUTH_WARNED:
        _AUTH_WARNED.add(key)
        print(f"{UI.YELLOW}[BRAIN-AUTH] {text}{UI.RESET}")


# Module-level env read (no I/O, no socket): mirrors SENSOR_PIPE_ENABLED.
BRAIN_AUTH_SECRET = _brain_secret()

# ⚡ Import Cython Hotspots (Phase 19 GAP-1: Wire Phase 17 module)
# Old: tried pyximport with broken brain/cython/aegis_hotspot.pyx (never compiled)
# New: uses compiled aegis_brain_cython module (Phase 17)
# BRAIN-FASTPATH-FIX: the Case-2 pre-filter detectors are imported here
# too; identical pure-Python mirrors exist (fallback below + the bridge),
# so the pre-filter block runs on every build, not only where the
# accelerator module was compiled.
try:
    from aegis_brain_cython.bridge import (
        scan_payload as cython_scan_payload,
        get_severity as cython_get_severity,
        compute_defcon as cython_compute_defcon,
        is_available as cython_is_available,
        scan_nop_sled,
        scan_shellcode_markers,
        detect_repeated_byte,
    )
    CYTHON_AVAILABLE = cython_is_available()
    if CYTHON_AVAILABLE:
        print("[AEGIS BRAIN] Cython acceleration active (aegis_brain_cython.fast_scan)")
except ImportError as e:
    print(f"[AEGIS BRAIN] Warning: aegis_brain_cython not found ({e}) — using pure Python")
    CYTHON_AVAILABLE = False
    # Fallback stubs
    def cython_scan_payload(payload, patterns):
        for i, p in enumerate(patterns):
            if p in payload:
                return (i, p)
        return (-1, None)
    def cython_get_severity(s):
        return {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}.get(s, -1)
    def cython_compute_defcon(c, b, m, f):
        if c >= 1: return 1
        if b >= 3: return 2
        if m >= 10: return 3
        if m >= 1: return 4
        return 5

    # BRAIN-FASTPATH-FIX: Case-2 pre-filter mirrors. Behaviorally identical
    # to aegis_brain_cython/bridge.py and to the retired
    # aegis_hotspot.pyx hotspots (longest NOP run / marker list / longest
    # repeated-byte run) -- keep the mirrors in sync.
    def scan_nop_sled(payload, min_seq=50):
        best = 0
        best_offset = 0
        run = 0
        start = 0
        for i, byte in enumerate(payload):
            if byte == 0x90:
                if run == 0:
                    start = i
                run += 1
                if run > best:
                    best = run
                    best_offset = start
            else:
                run = 0
        return (best >= min_seq, best, best_offset)

    def scan_shellcode_markers(payload):
        results = []
        if len(payload) < 4:
            return results
        i = payload.find(b"\x0c\x0c\x0c\x0c")
        if i != -1:
            results.append(("heap_spray_0c", i))
        if len(payload) >= 8:
            i = payload.find(b"meterpre")
            if i != -1:
                results.append(("meterpreter", i))
        i = payload.find(b"\xcc" * 8)
        if i != -1:
            results.append(("int3_padding", i))
        return results

    def detect_repeated_byte(payload, min_run=200):
        if len(payload) < min_run:
            return (False, 0, 0, 0)
        run_byte = payload[0]
        run_len = 1
        start = 0
        best = 0
        best_byte = 0
        best_offset = 0
        for i in range(1, len(payload)):
            byte = payload[i]
            if byte == run_byte:
                run_len += 1
                if run_len > best:
                    best = run_len
                    best_byte = run_byte
                    best_offset = start
            else:
                run_byte = byte
                run_len = 1
                start = i
        if best >= min_run:
            return (True, best_byte, best, best_offset)
        return (False, 0, 0, 0)

LOG_FILE = "logs/anomalous.json"
RULES_FILE = os.path.join(os.path.dirname(__file__), "..", "configs", "Rules.json")
MAX_PAYLOAD_SIZE = 4096
# B2-SCANVIS-048: chunked-scan geometry. Windows of SCAN_CHUNK bytes with
# SCAN_OVERLAP overlap replace the old first-4096-bytes prefix scan, so a
# marker past 4KB in a Case-2 UDP payload (up to 64KB) is still found.
# Overlap covers any realistic marker split across a window edge.
SCAN_CHUNK = MAX_PAYLOAD_SIZE
SCAN_OVERLAP = 1024

# B2-LOGTH-041: anomaly-log write throttle. anomalous.json is append-only
# and the daemon/console tail readers track it by offset or open handle, so
# in-place truncation or rename-rotation would blind them on Windows. The
# append rate is capped per wall-clock window; when the file itself grows
# past a hard size ceiling the append is shed instead of rotated, and the
# shed is counted. Excess findings are still delivered to the sensor pipe +
# bridge (bounded elsewhere) and counted in DROPPED_COUNT so HEALTH shows
# the shed instead of hiding it.
LOG_BURST_MAX = 100
LOG_WINDOW_SEC = 60.0
_log_window_start = 0.0
_log_window_count = 0

# Hard ceiling on the append-only anomaly log (bytes). 0 disables the cap.
# Default 64 MiB: large enough for long runs, small enough that an
# unattended host does not fill its disk. The active file is never shrunk
# in place (that would break offset-tracking tail readers); shedding the
# append is the only tail-safe bound.
try:
    ANOMALOUS_MAX_BYTES = int(os.environ.get("AEGIS_ANOMALOUS_MAX_BYTES", str(64 * 1024 * 1024)))
except (TypeError, ValueError):
    ANOMALOUS_MAX_BYTES = 64 * 1024 * 1024


def anomaly_log_allowed():
    """Sliding-window gate for anomalous.json appends. Never raises."""
    global _log_window_start, _log_window_count, DROPPED_COUNT
    now = time.monotonic()
    if now - _log_window_start >= LOG_WINDOW_SEC:
        _log_window_start = now
        _log_window_count = 0
    if _log_window_count >= LOG_BURST_MAX:
        DROPPED_COUNT += 1
        DROP_REASONS["log_throttle"] += 1
        return False
    _log_window_count += 1
    return True

class UI:
    DANGER  = '\033[91;1m'
    RED     = '\033[91m'
    CYAN    = '\033[96m'
    YELLOW  = '\033[93m'
    GREEN   = '\033[92m'
    BOLD    = '\033[1m'
    DIM     = '\033[2m'
    RESET   = '\033[0m'

# ====== Rule Loading ======

def load_rules_from(path):
    """Load a rules file, skipping _comment pseudo-rules.

    Raises (OSError, ValueError, UnicodeDecodeError) on torn/missing/invalid
    files so callers can decide: startup may fail closed, but hot-reload
    must keep the old engine (see maybe_reload_rules).
    """
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    if not isinstance(raw, dict) or not isinstance(raw.get("nids_rules"), list):
        raise ValueError("rules file must be an object with a nids_rules array")
    # Filter out _comment pseudo-rules
    rules = [r for r in raw.get("nids_rules", [])
             if isinstance(r, dict) and "rule_id" in r]
    return {"nids_rules": rules}


def load_rules():
    """Load Rules.json, skip _comment entries."""
    if os.path.exists(RULES_FILE):
        return load_rules_from(RULES_FILE)
    return {"nids_rules": []}


def maybe_reload_rules(path, last_mtime, rules_data, tier2_engine):
    """Hot-reload guard for the Tier-2 loop (B2-HOTRL-034).

    Returns (rules_data, tier2_engine, last_mtime, reloaded, reason) and
    never raises: a torn write (partial JSON from a concurrent Rules.json
    save), a missing file, or an invalid shape keeps the old engine so one
    bad reload cannot kill detection. Startup still fails closed via
    load_rules_from; this is the loop-safe wrapper.
    """
    try:
        current_mod_time = os.path.getmtime(path)
    except OSError:
        return rules_data, tier2_engine, last_mtime, False, "stat_failed"
    if current_mod_time <= last_mtime:
        return rules_data, tier2_engine, last_mtime, False, "unchanged"
    try:
        fresh_data = load_rules_from(path)
        fresh_engine = compile_tier2_rules(fresh_data)
        try:
            init_cython_engine(fresh_data)
        except Exception:
            pass  # Cython is a pure speedup; the Python engine is authoritative
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"{UI.YELLOW}[!] Rules reload skipped ({exc}); keeping previous engine.{UI.RESET}")
        return rules_data, tier2_engine, last_mtime, False, "load_failed"
    return fresh_data, fresh_engine, current_mod_time, True, "reloaded"

# ====== Firewall IPS ======
#
# T8 (Step 26) architectural invariant: NO Python / Go / TypeScript /
# Brain / RAG / CLI / Detection path may reach enforcement except
# through the Rust PEP (ADR-0001, shield/src/pep.rs). The brain
# therefore routes block requests to aegisctl (which submits a
# control request via IPC -> dispatcher -> rust_pep_integration ->
# aegis_pep_evaluate). The brain itself is now advisory: it detects,
# classifies, and **requests** enforcement; it never executes it
# directly. The subprocess.netsh and bridge.block_ip direct calls
# that existed here before T8 have been removed; the brain's job is
# to emit a request and wait for the result.

AEGISCTL_BIN = os.environ.get("AEGISCTL_BIN", "python")
AEGISCTL_PATH = os.environ.get(
    "AEGISCTL_PATH",
    os.path.join(os.path.dirname(__file__), "..", "tools", "aegisctl.py"),
)


def request_enforcement_via_pep(
    action: str,
    target_ip: str,
    target_port: int,
    rule_id: str,
    reason: str,
) -> tuple[str, str]:
    """Submit a privileged action to the Rust PEP via aegisctl.

    Returns (status, message) where status is one of
    ENFORCED / REJECTED / DEFERRED / FAILED / NO_OP. ENFORCED is
    reserved for a validated EnforcementReceipt; a process exit code or
    text response is never sufficient.

    In environments where aegisctl is not available (e.g. unit tests
    without a supervisor), the function falls back to returning
    FAILED with a diagnostic, NOT to any direct enforcement. This
    keeps the brain from re-introducing a bypass.
    """
    # The current control contract has no receipt-producing block command.
    # Refuse the request instead of invoking the legacy local block-list CLI,
    # which cannot prove provider identity, filter ownership, or host effect.
    _ = (action, target_ip, target_port, rule_id, reason, AEGISCTL_BIN, AEGISCTL_PATH)
    return ("FAILED", "enforcement receipt unavailable; prevention gate is closed")


def apply_firewall_block(ip_address, rule_name="AEGIS", *, target_port=None, rule_id=None, protocol=6):
    """Request a block via aegisctl -> Rust PEP. The brain itself
    does NOT execute the firewall mutation; the Rust PEP is the
    sole authority (T8)."""
    print(f"{UI.YELLOW}[IPS] Requesting block for {ip_address} via Rust PEP (rule {rule_name})...{UI.RESET}")
    if target_port is None or rule_id is None:
        print(f"{UI.YELLOW}[!] Block for {ip_address} DEFERRED: exact port and numeric policy id are required{UI.RESET}")
        return False
    status, message = request_enforcement_via_pep(
        action="block",
        target_ip=ip_address,
        target_port=target_port,
        rule_id=str(rule_id),
        reason=f"Aegis Tier-2 deep inspection match (rule {rule_name})",
    )
    if status == "ENFORCED":
        print(f"{UI.DANGER}[IPS] Block for {ip_address} ENFORCED with validated receipt{UI.RESET}")
        return True
    print(f"{UI.YELLOW}[!] Block for {ip_address} {status}: {message}{UI.RESET}")
    return False

# ====== Regex Engine ======

def compile_tier2_rules(rules_data):
    """Compile all regex/match patterns from rules into fast regex objects."""
    compiled = {}
    for r in rules_data.get("nids_rules", []):
        name = r.get("name", "")
        regex_str = r.get("regex_pattern", "")
        match_str = r.get("match_pattern", "")

        # Prefer regex_pattern first (most specific)
        if regex_str:
            try:
                compiled[name] = re.compile(regex_str, re.DOTALL)
            except Exception as e:
                print(f"{UI.YELLOW}[!] Invalid regex in {name}: {e}{UI.RESET}")

        # Fall back to match_pattern (literal string match)
        elif match_str:
            try:
                escaped = re.escape(match_str)
                # Allow hex escapes to remain as literal patterns
                escaped = escaped.replace(r"\\x", r"\x")
                compiled[name] = re.compile(escaped, re.DOTALL)
            except Exception as e:
                print(f"{UI.YELLOW}[!] Error compiling match_pattern for {name}: {e}{UI.RESET}")

    return compiled

def run_regex_scan(payload, tier2_engine, rules_data):
    """
    Scan a payload against all compiled Tier-2 regex rules.
    Returns (rule_name, policy, rule_id, severity) if match found, else None.

    B2-SCANVIS-048: chunked windows, not prefix-only. The old code scanned
    only the first 4096 bytes, so a marker past 4KB in a Case-2 UDP payload
    (up to 64KB) was silently missed — padding evasion. Windows of
    SCAN_CHUNK bytes with SCAN_OVERLAP overlap are scanned in order; the
    first match wins, preserving the single-window priority (Cython
    fast-path, then rules order) inside every window. Structural big-blob
    threats (NOP sleds, shellcode markers, heap spray) are additionally
    covered by the Cython pre-filters on the full buffer upstream.

    T5b: if the Cython `brain.cython` extension is compiled, dispatch to the
    Cython fast-path (C-level loop over pre-built re.Pattern arrays) and
    return the 4-tuple shape. Otherwise fall back to the pure-Python loop.
    The two paths are proven equivalent by
    `tests/cython/test_cython_correctness.py`.
    """
    text = str(payload)
    for window in _scan_windows(text):
        result = _scan_window(window, tier2_engine, rules_data)
        if result is not None:
            return result
    return None


def _scan_windows(text):
    """Yield SCAN_CHUNK slices with SCAN_OVERLAP overlap (last window short)."""
    if len(text) <= SCAN_CHUNK:
        yield text
        return
    start = 0
    while start < len(text):
        yield text[start:start + SCAN_CHUNK]
        if start + SCAN_CHUNK >= len(text):
            break
        start += SCAN_CHUNK - SCAN_OVERLAP


def _scan_window(safe_payload, tier2_engine, rules_data):
    """Single-window scan: the pre-B2-SCANVIS-048 run_regex_scan body."""
    if CYTHON_REGEX_AVAILABLE and _cython_engine is not None:
        result = _cython_scan(safe_payload, _cython_engine)
        if result is not None:
            name, policy, rule_id, severity, _index = result
            return (name.decode("utf-8"), policy.decode("utf-8"), rule_id.decode("utf-8"), severity)

    for r in rules_data.get("nids_rules", []):
        name = r.get("name", "")
        rule_id = r.get("rule_id", "UNKNOWN")
        regex_matcher = tier2_engine.get(name)

        if regex_matcher and regex_matcher.search(safe_payload):
            policy = r.get("action", "Alert").upper()
            severity_str = r.get("severity", "Medium")
            severity_map = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
            severity = severity_map.get(severity_str, 1)
            return (name, policy, rule_id, severity)

    return None


def run_detection_result(event_id, payload, tier2_engine, rules_data):
    """Run the canonical scanner and return the policy-neutral result schema.

    This is the production seam for Python fallback and Cython fast-path. It
    deliberately returns detection metadata only; policy and host effects are
    handled by the Core/Rust PEP path.
    """
    if scan_to_detection_result is None:
        from brain.detection_result import DetectionResult, SCAN_UNAVAILABLE
        result = DetectionResult(
            event_id=event_id,
            reason="detection_adapter_unavailable",
            scan_status=SCAN_UNAVAILABLE,
        )
        result.validate()
        return result
    return scan_to_detection_result(
        event_id,
        payload,
        rules_data,
        tier2_engine,
        run_regex_scan,
    )


# T5b: Cython fast-path state. The Cython extension is imported lazily so
# that a missing/old .pyd never breaks the brain. If the import fails, the
# scan loop above runs in pure-Python and the `CYTHON_REGEX_AVAILABLE`
# flag is False. This is the AC4 evidence: the brain keeps working without
# any privileged binding; Cython is a pure speedup.
_cython_engine = None
CYTHON_REGEX_AVAILABLE = False
try:
    from brain.cython import is_cython_available, build_engine as _cython_build_engine, scan_cython as _cython_scan  # noqa: E401
    CYTHON_REGEX_AVAILABLE = is_cython_available()
except Exception:  # noqa: BLE001  (intentional: never let a missing Cython break the brain)
    pass


def init_cython_engine(rules_data):
    """T5b: pre-build the Cython engine from the loaded rules.

    Called once after `load_rules()` and before the main event loop. Sets the
    module-level `_cython_engine` and returns True if Cython is being used.
    """
    global _cython_engine
    if not CYTHON_REGEX_AVAILABLE:
        return False
    _cython_engine = _cython_build_engine(rules_data)
    return True

# ====== Log Writing ======

def _anomalous_log_capped(path=None):
    """True when the append-only anomaly log has reached its hard size ceiling.

    The active file is never shrunk in place (offset-tracking tail readers on
    Windows would go blind), so the ceiling sheds the append instead. A
    missing file or a stat error is treated as "not capped" so a transient
    filesystem hiccup never suppresses a finding. Never raises.
    """
    if not ANOMALOUS_MAX_BYTES or ANOMALOUS_MAX_BYTES <= 0:
        return False
    target = path or LOG_FILE
    try:
        return os.path.getsize(target) >= ANOMALOUS_MAX_BYTES
    except OSError:
        return False


def _anomalous_log_bytes(path=None):
    """Current size of the anomaly log, or None when it does not exist."""
    try:
        return os.path.getsize(path or LOG_FILE)
    except OSError:
        return None


def _rotate_anomalous_log(path=None):
    """Move a capped anomaly log aside so appends can resume. Never raises.

    Rotation renames (never truncates) the active file, so the retired bytes
    stay readable at `<file>.1` and an offset-tracking reader that lost its
    position can re-read the rotated file in full. Newest backup is `.1`;
    `ANOMALOUS_BACKUPS` generations are kept and the oldest is replaced.
    Returns True only when the active path is free for a fresh append.
    """
    global ANOMALY_LOG_ROTATIONS
    target = path or LOG_FILE
    if ANOMALOUS_BACKUPS <= 0:
        return False
    try:
        for idx in range(ANOMALOUS_BACKUPS - 1, 0, -1):
            older = "%s.%d" % (target, idx)
            if os.path.exists(older):
                os.replace(older, "%s.%d" % (target, idx + 1))
        os.replace(target, "%s.1" % target)
    except OSError:
        return False
    ANOMALY_LOG_ROTATIONS += 1
    return True


def write_anomaly_log(log_entry, attack_type, policy, rule_id, status="DETECTED", path=None):
    """Write an anomaly log entry to anomalous.json.

    Returns "WRITTEN", "THROTTLED" (burst cap), or "SIZE_CAPPED" (hard file
    ceiling reached). Only the unbounded file append is shed, and the shed is
    counted. Whether a shed finding is still delivered is the CALLER's
    business: Case 2 (brain-only Tier-2) delivers regardless, while Case 1
    (an echo of an event the daemon already owns) delivers nothing on
    purpose. Measured 2026-11-08: Case 1 is ~all production traffic, so a
    high throttle count with out_events 0 is normal.
    """
    if _anomalous_log_capped(path):
        # Rotate first so the finding is still recorded; only a host that
        # cannot rotate (backups disabled, or the rename failed) sheds it.
        if not _rotate_anomalous_log(path):
            global DROPPED_COUNT
            DROPPED_COUNT += 1
            DROP_REASONS["log_size_cap"] += 1
            return "SIZE_CAPPED"
    if not anomaly_log_allowed():
        return "THROTTLED"
    log_entry["attack_type"] = attack_type
    log_entry["policy"] = policy
    log_entry["rule_id"] = rule_id
    log_entry["status"] = status
    log_entry["brain_timestamp"] = datetime.now().isoformat()

    with open(path or LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(log_entry) + "\n")
    return "WRITTEN"

# ====== Tier-2 sensor-pipe return contract (T2-BRAIN-023) ======
# The daemon owns a JSON sensor pipe (\\.\pipe\aegis_sensor_pipe_t1) that
# feeds the canonical event queue. The brain may report Tier-2 findings
# there with explicit brain_tier2 provenance; the daemon records them as
# advisory anomaly_detected events (never host effects).
# Opt-in only: set AEGIS_SENSOR_PIPE=1. Default off = no behavior change.
SENSOR_PIPE_NAME = r"\\.\pipe\aegis_sensor_pipe_t1"
SENSOR_PIPE_ENABLED = os.environ.get("AEGIS_SENSOR_PIPE", "0") == "1"


def fnv1a32(value: str) -> int:
    """FNV-1a 32-bit, identical to Zig hashRuleId and the contract pin table."""
    digest = 0x811C9DC5
    for byte in value.encode("utf-8"):
        digest ^= byte
        digest = (digest * 0x01000193) & 0xFFFFFFFF
    return digest


def build_sensor_payload(match_name, rule_id, severity, src_ip, dst_ip="0.0.0.0",
                         src_port=0, dst_port=0, protocol="TCP"):
    """Build the sensor-pipe document for one Tier-2 finding.

    String rule IDs ("R0056", "CYTHON-001") are hashed with FNV-1a so the
    numeric rule_id matches the Zig detector's rule-id space; integers pass
    through unchanged. Every document declares the CONTRACT-11 wire version
    so the Zig reader can refuse an unknown or malformed producer.
    """
    numeric_rule = rule_id
    if isinstance(rule_id, str):
        numeric_rule = fnv1a32(rule_id) if not rule_id.isdigit() else int(rule_id)

    # T2-BRAIN-023 cross-language fix: detection_scan returns 0..3, while the
    # Zig sensor adapter accepts the shared Low/Medium/High/Critical vocabulary.
    severity_labels = {0: "Low", 1: "Medium", 2: "High", 3: "Critical"}
    if isinstance(severity, bool):
        severity = "Unknown"
    elif isinstance(severity, int):
        severity = severity_labels.get(severity, "Unknown")

    return {
        "v": BRAIN_WIRE_VERSION,
        "source": "brain_tier2",
        "attack_type": match_name,
        "rule_id": numeric_rule,
        "severity": severity,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
    }


# T2-BRAIN-023b: Cython is the primary Python->C edge (standing rule).
# sensor_pipe wraps kernel32 pipe I/O in C; the ctypes sender below stays
# as the transport fallback so the brain keeps working with no .pyd built.
try:
    from brain.cython.sensor_pipe import send_bytes as _cython_send_bytes
except Exception:  # noqa: BLE001 (missing/stale .pyd must never break the brain)
    _cython_send_bytes = None


def _send_via_ctypes(pipe_name: str, data: bytes) -> str:
    """ctypes transport fallback for the sensor pipe (no .pyd case).

    Byte-for-byte the same contract as the Cython sender: SENT/FAILED.
    """
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = k32.CreateFileW(
            pipe_name, 0x40000000 | 0x80000000, 0, None, 3, 0, None,
        )
        if handle == wintypes.HANDLE(-1).value:
            return "FAILED"
        try:
            written = wintypes.DWORD(0)
            ok = k32.WriteFile(handle, data, len(data), ctypes.byref(written), None)
            if not ok or written.value != len(data):
                return "FAILED"
        finally:
            k32.CloseHandle(handle)
        return "SENT"
    except Exception:
        return "FAILED"


def send_to_sensor_pipe(payload: dict) -> str:
    """Deliver one finding to the daemon sensor pipe.

    Returns SENT, FAILED, or DISABLED (opt-in flag off). FAILED is an
    operator-visible transport failure, never a detection claim.
    Primary path is the Cython sender; ctypes is the fallback.
    """
    if not SENSOR_PIPE_ENABLED:
        return "DISABLED"
    data = json.dumps(payload).encode("utf-8")
    if _cython_send_bytes is not None:
        try:
            return _cython_send_bytes(SENSOR_PIPE_NAME, data)
        except Exception:
            pass  # fall through to the ctypes transport fallback
    return _send_via_ctypes(SENSOR_PIPE_NAME, data)


def deliver_finding(payload: dict) -> str:
    """Send one Tier-2 finding and count it only when the transport accepted it.

    B2-OUTCNT-058: `out_events` was declared, reported on HEALTH, and never
    incremented — the supervisor read a permanent 0 even while findings were
    being delivered, which reads as "the return path is dead". Counting here
    (SENT only; FAILED/DISABLED are not emissions) makes the counter mean
    exactly what the schema says: findings the brain handed to the daemon.
    """
    global OUT_EVENT_COUNT, PIPE_FAIL_COUNT
    result = send_to_sensor_pipe(payload)
    if result == "SENT":
        OUT_EVENT_COUNT += 1
    elif result == "FAILED":
        # RB-017: count it, so HEALTH can show a broken return path instead of
        # a silently empty one. Never a detection claim, never retried here.
        PIPE_FAIL_COUNT += 1
    return result


# ====== Bridge Event Polling ======

def poll_bridge_events():
    """Poll C++ bridge for new events (every 10 iterations)."""
    """Poll C++ Bridge for events from other subsystems (Zig, Rust, Go)."""
    if not BRIDGE_AVAILABLE:
        return

    count = bridge.get_event_count()
    for _ in range(min(count, 50)):  # Process up to 50 events per poll
        event = bridge.pop_event()
        if event is None:
            break

        # Process Tier-1 events from Zig Core that need Tier-2 inspection
        if event.tier_result == 1:  # Tier-1 match from Zig
            defcon = bridge.get_defcon_level()
            try:
                label = bridge.get_defcon_label() if BRIDGE_AVAILABLE else "UNKNOWN"
            except Exception:
                label = "UNKNOWN"
            print(f"{UI.CYAN}[BRIDGE]{UI.RESET} Tier-1 event received — "
                  f"Rule ID: {event.rule_id} | DEFCON: {defcon} ({label})")

        elif event.tier_result == 0:  # Forwarded — no Tier-1 match
            # These events need Tier-2 regex inspection
            pass  # Already handled via UDP from Zig

# ====== Main Brain Loop ======

def _health_response() -> dict:
    """Supervisor-visible HEALTH payload (Gate-A schema + AUTH posture).

    Factored out of the loop so tests pin the schema without sockets.
    The "auth" key is posture only ("on"/"off", from the import-time
    secret read) -- the secret value never leaves the process.
    """
    return {
        "component":     "brain",
        "state":         "RUNNING",
        "pid":           os.getpid(),
        "uptime_ms":     int(time.time() * 1000 - BRAIN_START_MS),
        "last_event_ms": int((time.time() - LAST_EVENT_TS) * 1000) if LAST_EVENT_TS else 0,
        "auth":          "on" if BRAIN_AUTH_SECRET is not None else "off",
        "wire_version":  BRAIN_WIRE_VERSION,
        "wire_versions": dict(WIRE_VERSIONS),
        "counters": {
            "in_events":  IN_EVENT_COUNT,
            "out_events": OUT_EVENT_COUNT,
            "errors":     ERROR_COUNT,
            "dropped":    DROPPED_COUNT,
        },
        # BRAIN-LOG-ROTATE-001: additive, so an operator can see the ceiling,
        # the current size and whether rotation is what keeps ingestion alive.
        "anomaly_log": {
            "path": LOG_FILE,
            "bytes": _anomalous_log_bytes(),
            "max_bytes": ANOMALOUS_MAX_BYTES,
            "backups": ANOMALOUS_BACKUPS,
            "rotations": ANOMALY_LOG_ROTATIONS,
        },
        # RB-017: why messages were dropped, so a red gate names its cause.
        "drops": dict(DROP_REASONS),
        # RB-017: the return path's own state, so "out_events 0" can be read
        # correctly from HEALTH: disabled, failing, or simply quiet.
        "sensor_pipe": {
            "enabled":   SENSOR_PIPE_ENABLED,
            "transport": "cython" if _cython_send_bytes is not None else "ctypes",
            "state":     ("off" if not SENSOR_PIPE_ENABLED
                          else ("failing" if PIPE_FAIL_COUNT else "ok")),
            "failed":    PIPE_FAIL_COUNT,
        },
        "deps": [
            {"name": "core", "state": "RUNNING" if BRIDGE_AVAILABLE else "DEGRADED"},
        ],
    }


def main():
    global BRIDGE_AVAILABLE
    # G27 Gate-A: these globals are mutated by the event loop and read by
    # the HEALTH probe handler (defined inline in the loop below).
    global IN_EVENT_COUNT, OUT_EVENT_COUNT, ERROR_COUNT, DROPPED_COUNT
    global LAST_EVENT_TS

    # G27 Gate-A: --version flag. Print SEMVER + exit 0 so the supervisor
    # (and tests/runtime/test_version.py) can verify the brain reports a
    # parseable version. Must run BEFORE any other initialization (so a
    # missing DLL or Cython module does not mask the version output).
    # -v is also used by pytest and other runners, so only --version/-V
    # trigger a version exit at runtime (matching the import-time check).
    if "--version" in sys.argv or "-V" in sys.argv:
        # Keep a plain token before the ANSI banner so Windows supervisors and
        # version probes can parse the semantic version without escape codes.
        print("AEGIS BRAIN 2.0.0")
        print("\x1b[96m╔═════════════════════════════════════════════════════════════╗\x1b[0m")
        print("\x1b[96m║ \x1b[1mAEGIS BRAIN 2.0.0\x1b[0m                              \x1b[96m║\x1b[0m")
        print("\x1b[96m║  Regex Engine + IPS Enforcer + Bridge IPC                     ║\x1b[0m")
        print("\x1b[96m╠═════════════════════════════════════════════════════════════╣\x1b[0m")
        print("\x1b[96m║  Cython: " + ("\x1b[92mENABLED\x1b[0m" if CYTHON_AVAILABLE else "\x1b[91mDISABLED (pure-Python)\x1b[0m") + "                          ║\x1b[0m")
        print("\x1b[96m║  Bridge IPC: " + ("\x1b[92mCONNECTED\x1b[0m" if BRIDGE_AVAILABLE else "\x1b[91mSTANDALONE MODE\x1b[0m") + "               ║\x1b[0m")
        print("\x1b[96m║  Rules loaded: " + str(len(load_rules().get("nids_rules", []))) + "                          ║\x1b[0m")
        print("\x1b[96m╚═════════════════════════════════════════════════════════════╝\x1b[0m")
        sys.exit(0)

    os.makedirs("logs", exist_ok=True)

    # Box-drawing banner (64-char wide, ANSI colored) — matches Bridge/Core/Mouth
    C = UI.CYAN; R = UI.RESET; B = UI.BOLD; D = UI.DIM; G = UI.GREEN; Y = UI.YELLOW
    print()
    print(f"{C}╔════════════════════════════════════════════════════════════╗{R}")
    print(f"{C}║{R} {B}AEGIS BRAIN — Tier-2 Deep Inspection (Python){D} v2.0       {C}║{R}")
    print(f"{C}║{R} {D}Regex Engine + IPS Enforcer + Bridge IPC{D}               {C}║{R}")
    print(f"{C}╠════════════════════════════════════════════════════════════╣{R}")
    print(f"{C}║{R} {G}UDP 127.0.0.1:9999{D} │ {Y}Rules: configs/Rules.json{D}         {C}║{R}")
    print(f"{C}╚════════════════════════════════════════════════════════════╝{R}")
    print()

    # 🔗 Initialize C++ IPC Bridge
    if BRIDGE_AVAILABLE:
        rc = bridge.bridge_init()
        if rc == 0:
            print(f"{UI.GREEN}[BRIDGE] C++ IPC Bridge initialized — Python Brain connected{UI.RESET}")
        else:
            print(f"{UI.YELLOW}[BRIDGE] Warning: Bridge init failed (rc={rc}), running in standalone mode{UI.RESET}")
            BRIDGE_AVAILABLE = False
    else:
        print(f"{UI.YELLOW}[BRIDGE] aegis_bridge_ctypes not available — running in standalone mode{UI.RESET}")

    rules_data = load_rules()
    tier2_engine = compile_tier2_rules(rules_data)
    print(f"{UI.GREEN}[*] Compiled {len(tier2_engine)} regex rules for Deep Inspection.{UI.RESET}")

    # Advisory enrichment seam (IOC intel + behavioral + multivariate):
    # optional, exception-safe, verdicts untouched — see
    # brain/advisory_enrichment.py. Missing feed file = empty intel.
    global ENRICHER
    ENRICHER = AdvisoryEnricher()
    _loaded = enrichment_from_configs(ENRICHER, "configs")
    print(f"{UI.GREEN}[*] Advisory enrichment ENABLED (IOC indicators: {_loaded}).{UI.RESET}")
    if CYTHON_AVAILABLE:
        print(f"{UI.GREEN}[*] Cython Hotspots ENABLED (C-Speed Pre-filtering).{UI.RESET}")
    if init_cython_engine(rules_data):
        print(f"{UI.GREEN}[*] Cython Regex Scan ENABLED (T5b C-Speed loop).{UI.RESET}")
    elif CYTHON_REGEX_AVAILABLE:
        print(f"{UI.YELLOW}[*] Cython Regex Scan build failed; using pure-Python fallback.{UI.RESET}")

    # Show Bridge DEFCON status
    if BRIDGE_AVAILABLE:
        defcon = bridge.get_defcon_level()
        label = bridge.get_defcon_label()
        print(f"{UI.GREEN}[BRIDGE] Current DEFCON: {defcon} ({label}){UI.RESET}")

    UDP_IP = "127.0.0.1"
    UDP_PORT = 9999
    # EVT-177: --port N isolates a brain for tests/lab (default 9999
    # unchanged). The daemon always sends to 9999; an alternate port
    # receives only what is sent to it directly -- production flow is
    # untouched and the suite needs no live-brain outage.
    for _i, _arg in enumerate(sys.argv[1:]):
        if _arg == "--port" and _i + 2 <= len(sys.argv[1:]):
            try:
                UDP_PORT = int(sys.argv[1:][_i + 1])
            except ValueError:
                pass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((UDP_IP, UDP_PORT))

    print(f"{UI.GREEN}[*] Listening for Tier-1 Suspects on UDP {UDP_IP}:{UDP_PORT}...{UI.RESET}")
    # B2-AUTH-076: visible posture, secret value never printed.
    if BRAIN_AUTH_SECRET is not None:
        print(f"{UI.GREEN}[BRAIN-AUTH] shared-secret verification ON{UI.RESET}")
    else:
        print(f"{UI.YELLOW}[BRAIN-AUTH] no AEGIS_BRAIN_SECRET — loopback offers unauthenticated{UI.RESET}")

    # Hot-reload: watch Rules.json mtime for changes
    last_rule_mod_time = os.path.getmtime(RULES_FILE) if os.path.exists(RULES_FILE) else 0

    # Bridge event polling counter
    bridge_poll_counter = 0

    while True:
        # --- Hot-reload check (guarded: a torn write keeps the old engine) ---
        rules_data, tier2_engine, last_rule_mod_time, reloaded, _ = maybe_reload_rules(
            RULES_FILE, last_rule_mod_time, rules_data, tier2_engine)
        if reloaded:
            print(f"{UI.YELLOW}[!] Policy changed. Reloading Tier-2 Brain...{UI.RESET}")
            print(f"{UI.GREEN}[*] Re-compiled {len(tier2_engine)} regex rules.{UI.RESET}")

        # 🔗 Poll Bridge events every 10 iterations
        bridge_poll_counter += 1
        if bridge_poll_counter >= 10 and BRIDGE_AVAILABLE:
            bridge_poll_counter = 0
            poll_bridge_events()

        try:
            sock.settimeout(1.0)  # 1-second timeout for Bridge polling
            msg_bytes, addr = sock.recvfrom(65535)
            # B2-AUTH-076: split the optional "<hex>.<body>" envelope first.
            # HEALTH stays open by design (liveness only); detection
            # payloads without a MAC are dropped below when configured.
            envelope_mac, wire_body = split_brain_envelope(msg_bytes)
            if envelope_mac is not None:
                if BRAIN_AUTH_SECRET is not None and not verify_brain_mac(
                    wire_body, envelope_mac, BRAIN_AUTH_SECRET
                ):
                    DROPPED_COUNT += 1
                    DROP_REASONS["bad_mac"] += 1
                    _auth_warn_once("bad-mac", "dropping brain offer with bad MAC")
                    continue
                msg_bytes = wire_body
            raw_payload = msg_bytes.decode("utf-8", errors="ignore").strip()

            # G27 Gate-A: HEALTH probe. The supervisor sends a single-packet
            # JSON {"op":"HEALTH"} and expects a single-packet JSON response
            # matching the schema in RUNTIME_CONTRACT.md §4.1. This unblocks
            # TestBrainLifecycle in tests/runtime/test_harness_integration.py.
            try:
                health_check = json.loads(raw_payload)
                if isinstance(health_check, dict) and health_check.get("op") == "HEALTH":
                    health_response = _health_response()
                    sock.sendto(
                        json.dumps(health_response).encode("utf-8"),
                        addr,
                    )
                    continue
            except (json.JSONDecodeError, ValueError):
                pass  # Not a HEALTH request; fall through to normal handling

            # B2-AUTH-076: fail-closed gate. With a secret configured, a
            # detection payload without a MAC is a spoof attempt: drop and
            # count it (never reaches the block-request path). HEALTH is
            # already handled above and stays open by design.
            if envelope_mac is None and BRAIN_AUTH_SECRET is not None:
                DROPPED_COUNT += 1
                DROP_REASONS["no_mac"] += 1
                _auth_warn_once("no-mac", "dropping unauthenticated brain offer (secret configured)")
                continue

            # Parse incoming JSON from Zig Core
            try:
                log_entry = json.loads(raw_payload)
            except (json.JSONDecodeError, ValueError):
                DROPPED_COUNT += 1
                DROP_REASONS["malformed"] += 1
                continue
            # CONTRACT-11 v2: negotiate the wire version before reading any
            # field. Missing "v" is legacy v1; an unknown or non-integer
            # version is refused and counted instead of being guessed at.
            disposition = wire_version_disposition(log_entry)
            if disposition == "malformed":
                DROPPED_COUNT += 1
                DROP_REASONS["malformed"] += 1
                continue
            if disposition == "bad_version":
                DROPPED_COUNT += 1
                DROP_REASONS["bad_version"] += 1
                _auth_warn_once("bad-version", "dropping brain offer with unsupported wire version")
                continue
            WIRE_VERSIONS[disposition] += 1
            source = log_entry.get("source", "UNKNOWN")
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            # G27 Gate-A: increment health counters for the HEALTH probe.
            IN_EVENT_COUNT += 1
            LAST_EVENT_TS = time.time()

            # Extract attacker IP from Zig packet data
            src_ip = log_entry.get("src_ip", log_entry.get("source_ip", "Unknown"))
            # Zig may send "WFP_PIPE" / "TCP_SOCKET" as source — use addr as fallback
            if src_ip in ("WFP_PIPE", "TCP_SOCKET", "UNKNOWN", "Unknown", None):
                src_ip = addr[0] if addr else "Unknown"

            # Advisory analytics: fold EVERY event into the per-host rolling
            # window so behavioral baselines see real traffic; exception-safe.
            ENRICHER.observe_event(str(src_ip), str(log_entry.get("dst_ip", "")),
                                   int(log_entry.get("dst_port", 0) or 0),
                                   int(log_entry.get("protocol", 0) or 0))

            # =========================================================
            # Case 1: Zig already matched (Fast Pattern / Tier-1 Verified)
            #   Zig sends: attack_type, policy, severity, rule_id
            #   Brain only enforces IPS if policy requires blocking
            # =========================================================
            if log_entry.get("attack_type") and log_entry.get("reason") != "Forwarded: No Tier-1 Match":
                attack_type = log_entry.get("attack_type", "Unknown")
                policy = log_entry.get("policy", "Alert").upper()
                rule_id = log_entry.get("rule_id", "UNKNOWN")
                severity = log_entry.get("severity", "High")

                # 🔗 Use Bridge IPS decision for Tier-1 verified alerts
                if BRIDGE_AVAILABLE:
                    severity_map = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
                    sev_int = severity_map.get(severity, 1)
                    ips_decision = bridge.ips_decide(rule_id, sev_int, src_ip, policy.lower())
                    if ips_decision == "block":
                        policy = "BLOCK"

                print(f"{UI.CYAN}[TIER-1 VERIFIED]{UI.RESET} {ts} | {attack_type} | Policy: {policy} | Severity: {severity}")

                # Enforce IPS: block attacker IP if policy is DROP/BLOCK
                status = "DETECTED"
                if policy in ("DROP", "BLOCK") and src_ip != "Unknown":
                    if apply_firewall_block(src_ip, rule_id):
                        status = "BLOCKED"
                    else:
                        status = "BLOCK_FAILED"

                write_anomaly_log(log_entry, attack_type, policy, rule_id, status)
                # Advisory enrichment (IOC provenance + behavior score) is
                # attached AFTER the verdict is fully decided; it never
                # rewrites attack_type/policy/severity/status.
                _ad = ENRICHER.enrich(str(src_ip))
                if _ad:
                    log_entry["advisory_enrichment"] = _ad
                # No deliver_finding here, deliberately: this event CAME from
                # the daemon (Zig matched, sent it over UDP), so returning it
                # through the sensor pipe would hand the daemon its own event
                # back. Measured 2026-11-08: this path is ~all production
                # traffic, so HEALTH's drops.log_throttle (the 100/60s cap on
                # anomalous.json) and out_events 0 are both correct readings
                # of a quiet return path, not a broken one.
                continue

            # =========================================================
            # Case 2: No Tier-1 Match — Brain must run full regex scan
            #   Zig sends: raw_payload with reason "Forwarded: No Tier-1 Match"
            # =========================================================
            payload = log_entry.get("raw_payload", raw_payload)
            payload_bytes = payload.encode("utf-8", errors="ignore")

            # --- Case-2 fast-path pre-filter (BRAIN-FASTPATH-FIX: runs on
            # every build; accelerated bindings bind above, pure-Python
            # mirrors live in the import fallback, so detection never
            # depends on whether the accelerator module was compiled) ---
            cython_matched = False
            # 1. Check for NOP Sled
            found, count, offset = scan_nop_sled(payload_bytes, 50)
            if found:
                match_name = f"NOP Sled Detected (len={count})"
                match_policy = "BLOCK"
                match_rule_id = "CYTHON-001"
                match_severity = 3  # Critical
                cython_matched = True

            # 2. Check for Shellcode Markers
            if not cython_matched:
                markers = scan_shellcode_markers(payload_bytes)
                if markers:
                    marker_names = ", ".join([m[0] for m in markers])
                    match_name = f"Shellcode Markers: {marker_names}"
                    match_policy = "BLOCK"
                    match_rule_id = "CYTHON-002"
                    match_severity = 3  # Critical
                    cython_matched = True

            # 3. Check for Heap Spray
            if not cython_matched:
                found, byte_val, run_length, offset = detect_repeated_byte(payload_bytes, 200)
                if found:
                    match_name = f"Heap Spray Detected (byte={hex(byte_val)}, len={run_length})"
                    match_policy = "BLOCK"
                    match_rule_id = "CYTHON-003"
                    match_severity = 3  # Critical
                    cython_matched = True

            if cython_matched:
                print(f"{UI.DANGER}[CYTHON MATCH]{UI.RESET} {ts} | Threat: {match_name} | Policy: {match_policy} | Src: {src_ip}")
                
                # 🔗 Push Tier-2 match to C++ Bridge (for Dashboard)
                if BRIDGE_AVAILABLE:
                    bridge.push_tier2_match(
                        rule_id=match_rule_id,
                        src_ip=src_ip if src_ip != "Unknown" else "0.0.0.0",
                        dst_ip="0.0.0.0",
                        src_port=0,
                        dst_port=0,
                        protocol=6,
                        severity=match_severity,
                    )
                    ips_decision = bridge.ips_decide(
                        match_rule_id, match_severity, src_ip, match_policy.lower()
                    )
                    if ips_decision == "block":
                        match_policy = "BLOCK"

                # Enforce IPS
                status = "DETECTED"
                if match_policy in ("DROP", "BLOCK") and src_ip != "Unknown":
                    if apply_firewall_block(src_ip, match_rule_id):
                        status = "BLOCKED"
                    else:
                        status = "BLOCK_FAILED"

                write_anomaly_log(log_entry, match_name, match_policy, match_rule_id, status)
                _ad = ENRICHER.enrich(str(src_ip))
                if _ad:
                    log_entry["advisory_enrichment"] = _ad
                pipe_result = deliver_finding(build_sensor_payload(
                    match_name, match_rule_id, match_severity,
                    src_ip if src_ip != "Unknown" else "0.0.0.0",
                ))
                if pipe_result == "FAILED":
                    print(f"{UI.YELLOW}[SENSOR-PIPE] Tier-2 finding NOT delivered (transport failed){UI.RESET}")
                continue  # Skip regex scan if Cython already found a critical threat

            # --- 🐌 Pure Python Regex Scan (Fallback) ---
            result = run_regex_scan(payload, tier2_engine, rules_data)
            if result:
                match_name, match_policy, match_rule_id, match_severity = result
                print(f"{UI.DANGER}[TIER-2 MATCH]{UI.RESET} {ts} | Threat: {match_name} | Policy: {match_policy} | Src: {src_ip}")

                # 🔗 Push Tier-2 match to C++ Bridge (for Dashboard)
                if BRIDGE_AVAILABLE:
                    bridge.push_tier2_match(
                        rule_id=match_rule_id,
                        src_ip=src_ip if src_ip != "Unknown" else "0.0.0.0",
                        dst_ip="0.0.0.0",
                        src_port=0,
                        dst_port=0,
                        protocol=6,
                        severity=match_severity,
                    )
                    # Use Bridge IPS decision for Tier-2 matches
                    ips_decision = bridge.ips_decide(
                        match_rule_id, match_severity, src_ip, match_policy.lower()
                    )
                    if ips_decision == "block":
                        match_policy = "BLOCK"

                # Enforce IPS
                status = "DETECTED"
                if match_policy in ("DROP", "BLOCK") and src_ip != "Unknown":
                    if apply_firewall_block(src_ip, match_rule_id):
                        status = "BLOCKED"
                    else:
                        status = "BLOCK_FAILED"

                write_anomaly_log(log_entry, match_name, match_policy, match_rule_id, status)
                _ad = ENRICHER.enrich(str(src_ip))
                if _ad:
                    log_entry["advisory_enrichment"] = _ad
                pipe_result = deliver_finding(build_sensor_payload(
                    match_name, match_rule_id, match_severity,
                    src_ip if src_ip != "Unknown" else "0.0.0.0",
                ))
                if pipe_result == "FAILED":
                    print(f"{UI.YELLOW}[SENSOR-PIPE] Tier-2 finding NOT delivered (transport failed){UI.RESET}")
            else:
                print(f"[INFO] {ts} | Packet from {source} inspected — no Tier-2 match found.")

        except socket.timeout:
            # No UDP data — normal, allows Bridge polling
            continue
        except json.JSONDecodeError as e:
            print(f"{UI.YELLOW}[!] JSON Decode Error from {addr}: {e}{UI.RESET}")
        except Exception as e:
            # B2-ERRCNT-053: internal failures count on the HEALTH errors
            # counter (previously permanently zero — the supervisor could
            # never see brain errors). Malformed input above stays
            # uncounted: garbage transport is not a brain malfunction.
            # `global` is declared once at main() top (line ~598).
            ERROR_COUNT += 1
            print(f"{UI.DANGER}[ERROR]{UI.RESET} {e}")

if __name__ == "__main__":
    try:
        main()
    finally:
        # 🔗 Shutdown Bridge on exit
        if BRIDGE_AVAILABLE:
            bridge.bridge_shutdown()
            print("[BRIDGE] C++ IPC Bridge shutdown — Python Brain disconnected")
