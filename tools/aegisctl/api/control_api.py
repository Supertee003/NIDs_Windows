#!/usr/bin/env python3
"""AEGIS NIDS Control Plane API — Business logic shared by CLI, TUI, and WEB.

This module contains ALL enforcement and operational logic. The frontend
interfaces (CLI at tools/aegisctl.py and WEB at
tools/aegisctl/web_dashboard/) must be THIN clients that delegate to
this API. (There is no Python TUI; the operator TUI is the Go
nose/bubbletea interface.)

STRICT INVARIANT: No component may bypass the Rust PEP for enforcement.
All block/allow/quarantine requests route through aegis_pep_enforce() FFI.
Direct netsh/iptables/bridge.block_ip calls are NEVER permitted.
"""

from __future__ import annotations

import json
import ipaddress
import math
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Optional, Tuple, Any, List

# Ensure tools/ is on the path
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

# Repository root (three levels up from tools/aegisctl/api/)
REPO_ROOT = TOOLS_DIR.parent.parent.parent


def _product_version() -> str:
    """S5/N-01: repo-root VERSION is the single product-version authority."""
    try:
        return (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip() or "6.0.0"
    except OSError:
        return "6.0.0"


PRODUCT_VERSION = _product_version()

# Subsystem configuration
SUBSYSTEMS: Dict[str, Dict[str, Any]] = {
    "zig": {"language": "Zig", "start_cmd": "zig build", "pid_file": "pid/zig.pid"},
    "go_nose": {"language": "Go", "start_cmd": "cd nose && go build -o aegis-nose . && ./aegis-nose", "pid_file": "pid/go_nose.pid"},
    "go_aggregator": {"language": "Go", "start_cmd": "cd go/aggregator && go build -o aegis-aggregator . && ./aegis-aggregator", "pid_file": "pid/go_aggregator.pid"},
    "rust_pep": {"language": "Rust", "start_cmd": "cargo build --release", "pid_file": "pid/rust_pep.pid"},
    "rust_shield": {"language": "Rust", "start_cmd": "cd shield && cargo build --release", "pid_file": "pid/rust_shield.pid"},
    "c_bridge": {"language": "C++", "start_cmd": "cd bridge && cmake -B build && cmake --build build", "pid_file": "pid/c_bridge.pid"},
    "python_brain": {"language": "Python", "start_cmd": "python brain/windows_brain.py", "pid_file": "pid/brain.pid"},
    "typescript_policy": {"language": "TypeScript", "start_cmd": "cd ts_policy && npm run start", "pid_file": "pid/ts_policy.pid"},
}

# Health uptime is process uptime, not wall-clock epoch time.  Keeping the
# origin monotonic makes the control contract meaningful across clock changes.
_PROCESS_START_MONOTONIC_MS = time.monotonic_ns() // 1_000_000
CONTROL_PIPE = r"\\.\pipe\aegis_control"

WORKER_FAILURE_BITS = {
    0: "pipeline_init_failed",
    1: "sensor_init_failed",
    2: "nose_init_failed",
    3: "etw_init_failed",
    4: "fim_init_failed",
    5: "registry_init_failed",
}


def decode_worker_failure_mask(mask: Any) -> List[str]:
    """Decode the daemon's deterministic worker failure bitmask."""
    try:
        value = int(mask or 0)
    except (TypeError, ValueError):
        return []
    return [reason for bit, reason in WORKER_FAILURE_BITS.items() if value & (1 << bit)]


# One control request produces exactly one JSON document. The daemon owns one
# message-mode pipe instance and writes that document in chunks, while a single
# ReadFile can deliver at most the read buffer. A response larger than the
# buffer therefore arrives as several reads (ERROR_MORE_DATA = 234); treating
# the first read as the whole response made a large paged forensic response
# look like a hard transport failure. Accumulate until the document parses.
_PIPE_READ_CHUNK = 65536
_MAX_PIPE_READS = 256
_MAX_PIPE_RESPONSE_BYTES = 8 * 1024 * 1024
ERROR_MORE_DATA = 234
ERROR_BROKEN_PIPE = 109


def _response_document_complete(raw: bytes) -> bool:
    """True when raw already contains one complete JSON document.

    A partial read is never a control failure: the caller must keep reading
    until the accumulated bytes parse as a single document.
    """
    if not raw:
        return False
    try:
        json.loads(raw.decode("utf-8"))
        return True
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False


# CTRL-REFUSAL-001: `_query_daemon` collapses every non-ok envelope to None, so
# a permission refusal (AUTH_DENIED), a not-found (INCIDENT_NOT_FOUND) and a
# dead daemon were indistinguishable to an operator. The raw envelope is kept
# here so a caller that must explain itself can (see last_control_response);
# the None-returning contract is unchanged for every existing caller.
_LAST_RESPONSE: Dict[str, Any] = {}

# Absence is not contention. The retry loop below exists to ride out another
# client holding the single pipe instance; retrying a pipe that does not exist
# just adds 2.35 s of sleep per call, and `aegisctl status` makes several calls
# (system.status, system.health, health). On a host without the daemon -- CI on
# Linux, or a Windows host where the service is stopped -- that summed past the
# 10 s the contract tests allow and `status` looked hung instead of unavailable.
# The CreateFileW error is recorded so the loop can tell the two apart.
_LAST_PIPE_ERROR = 0
_PIPE_PROBE_SEQ = 0
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3


def _remember_response(command: str, response: Dict[str, Any]) -> None:
    _LAST_RESPONSE.clear()
    _LAST_RESPONSE.update({"command": command, **response})


def last_control_response(command: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """The last raw envelope for `command` (or any command when None)."""
    if not _LAST_RESPONSE:
        return None
    if command is not None and _LAST_RESPONSE.get("command") != command:
        return None
    return dict(_LAST_RESPONSE)


def _query_daemon(command: str, payload: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Query the running Zig daemon; return None when it is unavailable."""
    global _LAST_PIPE_ERROR, _PIPE_PROBE_SEQ
    _PIPE_PROBE_SEQ += 1
    if os.name != "nt":
        # The transport does not exist here, so the daemon is absent rather
        # than busy; the retry loop reads this to skip its backoff.
        _LAST_PIPE_ERROR = _ERROR_FILE_NOT_FOUND
        return None
    from ..envelope import build_v2_request

    request_bytes = build_v2_request(command, payload)
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        create_file.restype = wintypes.HANDLE
        write_file = kernel32.WriteFile
        write_file.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        write_file.restype = wintypes.BOOL
        read_file = kernel32.ReadFile
        read_file.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                              ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        read_file.restype = wintypes.BOOL
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        invalid_handle = ctypes.c_void_p(-1).value
        handle = create_file(CONTROL_PIPE, 0xC0000000, 0, None, 3, 0, None)
        if handle == invalid_handle:
            _LAST_PIPE_ERROR = ctypes.get_last_error()
            return None
        _LAST_PIPE_ERROR = 0
        try:
            sent = wintypes.DWORD(0)
            request_buf = ctypes.create_string_buffer(request_bytes)
            if not write_file(handle, request_buf, len(request_bytes), ctypes.byref(sent), None):
                return None

            chunks: List[bytes] = []
            total = 0
            for _ in range(_MAX_PIPE_READS):
                response_buf = ctypes.create_string_buffer(_PIPE_READ_CHUNK)
                received = wintypes.DWORD(0)
                ok = read_file(handle, response_buf, _PIPE_READ_CHUNK - 1, ctypes.byref(received), None)
                if received.value:
                    chunks.append(response_buf.raw[:received.value])
                    total += received.value
                    if total > _MAX_PIPE_RESPONSE_BYTES:
                        return None
                    if _response_document_complete(b"".join(chunks)):
                        break
                if ok:
                    # A successful read proves one more message arrived, not
                    # that the document is complete. GetLastError is only
                    # meaningful after a failed call and may hold a stale
                    # ERROR_BROKEN_PIPE here.
                    continue
                error = ctypes.get_last_error()
                if error == ERROR_BROKEN_PIPE:  # server closed after the document
                    break
                if error != ERROR_MORE_DATA:
                    return None
            raw = b"".join(chunks)
        finally:
            close_handle(handle)
        response = json.loads(raw.decode("utf-8"))
        if not isinstance(response, dict):
            return None
        _remember_response(command, response)
        if not response.get("ok"):
            return None
        data = response.get("data")
        if isinstance(data, dict):
            return data
        return response
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        if os.environ.get("AEGIS_DEBUG_CONTROL") == "1":
            print(f"[aegisctl] control pipe {command} failed: {exc}", file=sys.stderr)
        return None


def _daemon_subsystems(payload: Dict[str, Any]) -> List[Tuple[str, bool, Optional[int]]]:
    result = []
    for item in payload.get("subsystems", []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "unknown"))
        state = str(item.get("state", "STOPPED"))
        result.append((name, state in {"RUNNING", "READY"}, item.get("pid") or None))
    return result


def _query_daemon_retry(command: str, payload: Optional[Dict[str, Any]] = None, attempts: int = 7) -> Optional[Dict[str, Any]]:
    """Retry read-only queries because the daemon accepts one pipe client at a time.

    Contention is routine, not exceptional: the 1s dashboard refresh, web
    snapshots, pytest live-daemon tests, and operator scans all share the
    single control instance, and a full-ring verify holds it for seconds
    under load. Backoff (0.05→0.8s, ~3s worst over 7 attempts) rides out
    second-scale contention: a full-suite run measured `incidents top`
    reporting the daemon unavailable while another test held the pipe for a
    whole-ring verify. It still cannot make a verify-hogged pipe
    instantaneous — that needs daemon-side multi-instance, deliberately
    deferred (see EVIDENCE_INDEX GAP-015 notes) — but a transient hold no
    longer reads as a dead daemon.
    """
    delay = 0.05
    for attempt in range(attempts):
        seq = _PIPE_PROBE_SEQ
        result = _query_daemon(command, payload)
        if result is not None:
            return result
        if (_PIPE_PROBE_SEQ != seq
                and _LAST_PIPE_ERROR in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND)):
            # This attempt actually reached the transport and found no pipe, so
            # the daemon is absent, not busy: do not pay the backoff. A
            # monkeypatched or otherwise transport-free call never advances the
            # sequence, so it keeps the full retry contract.
            return None
        if attempt + 1 < attempts:
            time.sleep(delay)
            delay = min(delay * 2, 0.8)
    return None


def read_pid(name: str) -> Optional[int]:
    """Read PID from pid/ directory, return None if not found or not running."""
    pid_file = SUBSYSTEMS.get(name, {}).get("pid_file", "pid/{}.pid".format(name))
    # Support both relative and absolute paths
    full_path = TOOLS_DIR.parent.parent / pid_file
    if not full_path.exists():
        # Try relative to cwd
        if os.path.exists(pid_file):
            with open(pid_file, "r") as f:
                try:
                    return int(f.read().strip())
                except ValueError:
                    return None
        return None
    with open(full_path, "r") as f:
        try:
            pid = int(f.read().strip())
            # Verify process is still running
            if os.name == "nt":
                import ctypes
                return ctypes.windll.kernel32.OpenProcess(1, 0, pid) != 0 and pid or None
            else:
                os.kill(pid, 0)  # SIG0: check if exists
                return pid
        except (ValueError, ProcessLookupError, PermissionError, FileNotFoundError):
            return None


def is_process_running(pid: int) -> bool:
    """Check if a process is still running."""
    if pid is None:
        return False
    try:
        if os.name == "nt":
            import ctypes
            handle = ctypes.windll.kernel32.OpenProcess(1, 0, pid)
            return handle != 0
        else:
            os.kill(pid, 0)
            return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def get_subsystem_status(name: str) -> Dict[str, Any]:
    """Get the status of a subsystem."""
    pid = read_pid(name)
    if pid is not None and is_process_running(pid):
        return {"status": "RUNNING", "pid": pid}
    return {"status": "STOPPED", "pid": None}


def get_all_status() -> List[Tuple[str, bool, Optional[int]]]:
    """Get status of all subsystems."""
    daemon_status = _query_daemon_retry("system.status")
    if daemon_status is not None and daemon_status.get("subsystems") is not None:
        return _daemon_subsystems(daemon_status)
    daemon_health = _query_daemon_retry("system.health")
    if daemon_health is not None and daemon_health.get("subsystems") is not None:
        return _daemon_subsystems(daemon_health)
    results = []
    for name in SUBSYSTEMS:
        status = get_subsystem_status(name)
        results.append((name, status["status"] == "RUNNING", status["pid"]))
    return results


# --------------------------------------------------------------------------
# Bridge diagnostic (RB-017 step 3): honest brain-channel signal.
# --------------------------------------------------------------------------
# The daemon publishes no brain-channel posture (system.health carries no
# udp_brain/auth keys), so this synthesizes host-local truth: the UDP :9999
# listener owner. Anything sender-side is labeled as such; anything about
# the secret is reported as unknown unless it is this shell's own env
# (never another process's). Read-only; no pipe writes, no tree writes.

BRAIN_UDP_PORT = 9999
BRAIN_ENTRY_BASENAME = "windows_brain.py"


def _ps_output(script: str, timeout: int = 30) -> str:
    """Run one PowerShell probe; '' on any failure (unknown, never zero)."""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True, text=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    return (proc.stdout or "").strip()


def udp_listener_owner(port: int) -> Optional[Tuple[int, str, Optional[str]]]:
    """(pid, process name, command line) owning a local UDP listener.

    Returns None when there is no listener or the owner is unreadable.
    Command line may itself be None (e.g. elevated owner): callers must
    treat that as unknown identity, not as a negative.
    """
    if os.name != "nt":
        return None
    pid_text = _ps_output(
        "Get-NetUDPEndpoint -LocalPort %d -ErrorAction SilentlyContinue | "
        "Select-Object -ExpandProperty OwningProcess | Select-Object -First 1" % port
    )
    try:
        pid = int(pid_text.split()[0])
    except (ValueError, IndexError):
        return None
    name = _ps_output(
        "(Get-Process -Id %d -ErrorAction SilentlyContinue).ProcessName" % pid
    ) or None
    cmdline = _ps_output(
        "(Get-CimInstance Win32_Process -Filter \"ProcessId=%d\" "
        "-ErrorAction SilentlyContinue).CommandLine" % pid
    ) or None
    return (pid, name, cmdline)


def _udp_health(port: int, timeout_s: float = 2.0) -> Optional[Dict[str, Any]]:
    """One HEALTH probe datagram to a UDP listener; parsed dict or None.

    Supervisor-channel read (milliseconds, no control pipe, no tree).
    None means unknown (timeout/refused/garbage) -- never a negative.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout_s)
            s.sendto(b'{"op":"HEALTH"}', ("127.0.0.1", port))
            data, _ = s.recvfrom(65535)
        doc = json.loads(data.decode("utf-8", errors="ignore"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def brain_health() -> Optional[Dict[str, Any]]:
    """Brain HEALTH doc via one UDP probe, or None when unreachable.

    Public wrapper over _udp_health for CLI/TUI consumers (the leading
    underscore stays private). Carries state + counters when the brain
    answers; None is unknown, never a negative.
    """
    return _udp_health(BRAIN_UDP_PORT)


def bridge_diagnostic() -> Dict[str, Any]:
    """Brain-channel diagnostic document for `aegisctl bridge`.

    Keys: command, port, available, listener {pid, process, cmdline_match}
    or None, owner_is_brain True/False/None, this_shell_secret_configured
    bool, sender_side (daemon brain bit or None, labeled), note.
    Pure composition over udp_listener_owner + one budgeted health read;
    unit-pinned with both patched (no system touch in tests).
    """
    doc: Dict[str, Any] = {
        "command": "bridge",
        "port": BRAIN_UDP_PORT,
        "available": False,
        "listener": None,
        "owner_is_brain": None,
        "this_shell_secret_configured": bool(os.environ.get("AEGIS_BRAIN_SECRET", "")),
        "secret_posture": "unknown",
        "sender_side": None,
    }
    owner = udp_listener_owner(BRAIN_UDP_PORT)
    if owner is None:
        doc["reason"] = "no listener on :%d (brain not running)" % BRAIN_UDP_PORT
        doc["note"] = ("RB-017 step 3 needs a listener owned by the brain process; "
                       "start it supervised, then re-run.")
        return doc
    pid, name, cmdline = owner
    if cmdline is None:
        match: Optional[bool] = None
    else:
        match = BRAIN_ENTRY_BASENAME.lower() in cmdline.lower()
    doc["listener"] = {"pid": pid, "process": name, "cmdline_match": match}
    doc["owner_is_brain"] = match
    if match is True:
        doc["available"] = True
        doc["note"] = ("listener owned by the brain entrypoint; sender-side daemon bits "
                       "(if any) prove nothing alone -- this owner row is the honest signal.")
    elif match is False:
        doc["reason"] = ":%d owned by pid %s (%s), not the brain" % (BRAIN_UDP_PORT, pid, name)
        doc["note"] = "another process holds the brain port; stop it or move the brain."
    else:
        doc["reason"] = "owner command line unreadable (elevate?)"
        doc["note"] = "listener exists but identity is unknown, not negative."
    # EVT-156: ask the listener itself. The brain answers HEALTH with an
    # "auth" posture key (on/off, never the value). A schema-correct reply
    # from the listener pid corroborates identity when the command line is
    # unreadable, and reports posture otherwise. Timeout/garbage stays
    # "unknown" -- never a negative, never fabricated.
    health = _udp_health(BRAIN_UDP_PORT)
    if isinstance(health, dict):
        if health.get("auth") in ("on", "off"):
            doc["secret_posture"] = health["auth"]
        if match is None and health.get("pid") == pid:
            doc["owner_is_brain"] = True
            doc["available"] = True
            doc["note"] = ("command line unreadable, but the schema-correct HEALTH "
                           "reply comes from the listener pid itself: corroborated.")
    try:
        health = query_control("system.health") or {}
        subs = health.get("subsystems")
        if isinstance(subs, dict) and "brain" in subs:
            doc["sender_side"] = {"brain": subs.get("brain"), "label": "sender-side only"}
    except Exception:
        pass
    return doc


def load_rules() -> Dict[str, Any]:
    """Load rules from the single rule authority: configs/Rules.json.

    The previous fallback to config/Rules.json silently served a divergent
    rule set (its regex_patterns differed in two entries), so a caller could
    validate one rule set and act on another.
    """
    rules_file = REPO_ROOT / "configs" / "Rules.json"
    if rules_file.exists():
        with open(rules_file, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"nids_rules": []}


def compile_tier2_rules(rules_data: Dict[str, Any]) -> Dict[str, Any]:
    """Compile only the catalog's explicitly advisory Tier-2 regex lane.

    Zig remains the authoritative runtime detector through ``match_pattern``;
    this compiler is analytics-only and must fail closed if the catalog does
    not declare that ownership split.
    """
    contract = rules_data.get("pattern_contract", {})
    if (
        contract.get("match_pattern") != "zig_authoritative"
        or contract.get("regex_pattern") != "tier2_advisory"
    ):
        return {}
    compiled = {}
    for r in rules_data.get("nids_rules", []):
        name = r.get("name", "")
        regex_str = r.get("regex_pattern", "")
        match_str = r.get("match_pattern", "")

        if regex_str:
            try:
                compiled[name] = __import__("re").compile(regex_str, __import__("re").DOTALL)
            except Exception:
                pass

        elif match_str:
            try:
                escaped = __import__("re").escape(match_str)
                escaped = escaped.replace(r"\\x", r"\x")
                compiled[name] = __import__("re").compile(escaped, __import__("re").DOTALL)
            except Exception:
                pass

    return compiled


def run_regex_scan(payload: str, tier2_engine: Dict[str, Any], rules_data: Dict[str, Any]) -> Optional[Tuple[str, str, str, int]]:
    """Scan a payload against all compiled Tier-2 regex rules.

    Returns (rule_name, policy, rule_id, severity) if match found, else None.
    """
    safe_payload = str(payload)[:4096]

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


def request_enforcement_via_pep(
    action: str,
    target_ip: str,
    target_port: int,
    rule_id: str,
    reason: str,
    protocol: int = 6,
    event_id: Optional[int] = None,
    trace_id: Optional[int] = None,
) -> Tuple[str, str]:
    """Submit a privileged action request to the Rust PEP via aegisctl.

    Returns (status, message) where status is one of
    ENFORCED / REJECTED / DEFERRED / FAILED / NO_OP. ENFORCED requires a
    validated EnforcementReceipt; process exit status and human-readable
    CLI output are never sufficient.

    STRICT INVARIANT: This is the ONLY path for the brain/UI to request
    enforcement. Direct netsh/iptables/bridge.block_ip calls are NEVER
    permitted. The Rust PEP is the sole enforcement authority (ADR-0001).
    """
    if action.lower() != "block":
        return ("REJECTED", "only block requests are supported by the receipt route")
    try:
        dst_ip = int(ipaddress.IPv4Address(target_ip))
        policy_id = int(str(rule_id), 10)
    except (ValueError, TypeError):
        return ("REJECTED", "target_ip must be IPv4 and rule_id must be a numeric policy id")
    if not (1 <= int(target_port) <= 65535) or not (1 <= int(protocol) <= 255):
        return ("REJECTED", "destination port and protocol are out of range")
    if not event_id or not trace_id or int(event_id) <= 0 or int(trace_id) <= 0:
        return ("REJECTED", "event_id and trace_id are required for a linkable EnforcementReceipt")
    payload = {
        "dst_ip": dst_ip,
        "dst_port": int(target_port),
        "protocol": int(protocol),
        "policy_id": policy_id,
        "severity": 9,
        "reason": reason,
        "event_id": int(event_id),
        "trace_id": int(trace_id),
    }
    receipt = _query_daemon_retry("enforcement.block", payload=payload)
    if not is_valid_enforcement_receipt(receipt):
        return ("FAILED", "Rust PEP did not return a validated EnforcementReceipt")
    return ("ENFORCED", json.dumps(receipt, separators=(",", ":")))


def is_valid_enforcement_receipt(receipt: Any) -> bool:
    """Accept only a complete provider/read-back EnforcementReceipt."""
    if not isinstance(receipt, dict):
        return False
    if str(receipt.get("status", "")).upper() != "ENFORCED":
        return False
    if not bool(receipt.get("host_effect_confirmed", False)):
        return False
    if not str(receipt.get("provider", "")).strip():
        return False
    try:
        if int(receipt.get("receipt_version", 0) or 0) != 1:
            return False
    except (TypeError, ValueError):
        return False
    for field in ("request_id", "event_id", "policy_id", "filter_id", "trace_id", "audit_id"):
        try:
            if int(receipt.get(field, 0) or 0) <= 0:
                return False
        except (TypeError, ValueError):
            return False
    return True


def cleanup_enforcement_filter(filter_id: int) -> Tuple[str, str]:
    """Remove exactly the filter identified by a validated receipt."""
    if int(filter_id) <= 0:
        return ("REJECTED", "filter_id must be positive")
    result = _query_daemon_retry(
        "enforcement.unblock", payload={"filter_id": int(filter_id)}
    )
    if isinstance(result, dict) and result.get("status") == "ROLLED_BACK" and result.get("present") is False:
        return ("ROLLED_BACK", json.dumps(result, separators=(",", ":")))
    return ("ROLLBACK_PENDING", "exact filter absence could not be proven after removal")


def apply_firewall_block(
    ip_address: str,
    rule_name: str = "AEGIS",
    *,
    target_port: Optional[int] = None,
    rule_id: Optional[int] = None,
    protocol: int = 6,
) -> bool:
    """Request a block via aegisctl -> Rust PEP.

    The caller BRAIN/UI does NOT execute the firewall mutation; the Rust PEP
    is the sole authority. This is a thin wrapper that requests enforcement
    via the Control API; it never executes enforcement directly.

    Returns True only when a validated host-effect receipt is available.
    """
    # IP-only requests are not part of the active receipt-aware contract.
    # Keep this compatibility wrapper safe: callers must provide the exact
    # flow port and numeric policy identity before a request can be formed.
    if target_port is None or rule_id is None:
        return False

    status, message = request_enforcement_via_pep(
        action="block",
        target_ip=ip_address,
        target_port=target_port,
        rule_id=str(rule_id),
        protocol=protocol,
        reason=f"Aegis enforcement request (rule {rule_name})",
    )

    if status == "ENFORCED":
        return True
    return False


def get_defcon() -> Optional[Tuple[int, str]]:
    """Get DEFCON level — the daemon is the authority (FE-DEF-095a).

    Primary: daemon health defcon_level/defcon_label (control/defcon.zig
    ladder over daemon-owned counters). Fallback below is diagnostic-only:
    bridge IPC or a stale anomalous.json tail, kept so an offline daemon
    still shows something clearly labeled — never authoritative.

    Returns (level, label) or None if unavailable.
    """
    # Authority first: daemon health.
    try:
        health = get_health_payload()
        if isinstance(health, dict):
            level = health.get("defcon_level")
            label = health.get("defcon_label")
            if isinstance(level, int) and 1 <= level <= 5 and isinstance(label, str) and label:
                return level, label
    except Exception:
        pass

    # Diagnostic fallback (unchanged semantics, demoted authority).
    try:
        shared_paths = [
            TOOLS_DIR.parent.parent / "shared",
            TOOLS_DIR.parent.parent / "scripts" / "shared",
        ]
        for sp in shared_paths:
            if sp.exists():
                sys.path.insert(0, str(sp))
                import aegis_bridge_ctypes as bridge
                rc = bridge.bridge_init()
                if rc == 0:
                    level = bridge.get_defcon_level()
                    label = bridge.get_defcon_label()
                    bridge.bridge_shutdown()
                    if level is not None:
                        return level, label
    except Exception:
        pass

    # Fallback: check anomalous log file
    try:
        anomalous_log = TOOLS_DIR.parent.parent / "logs" / "anomalous.json"
        if anomalous_log.exists():
            import json
            with open(anomalous_log, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(max(0, f.seek(0, 2) - 8192))
                lines = f.readlines()
                for line in reversed(lines):
                    line = line.strip()
                    if line:
                        try:
                            data = json.loads(line)
                            if "defcon_level" in data:
                                labels = {1: "COCKED PISTOL", 2: "DOUBLE TAKE", 3: "ROUND HOUSE", 4: "FAST PACE", 5: "FADE OUT"}
                                return data["defcon_level"], labels.get(data["defcon_level"], "UNKNOWN")
                        except (json.JSONDecodeError, KeyError):
                            continue
    except Exception:
        pass

    return None


def get_active_rules() -> List[Dict[str, Any]]:
    """Get active rules from the rules file."""
    rules_data = load_rules()
    return rules_data.get("nids_rules", [])


def query_control(command: str, payload: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """Run a read-only control-plane query through the protected pipe."""
    return _query_daemon_retry(command, payload=payload)


def rule_id_to_u32(value: str) -> int:
    """Rule id string to the daemon's numeric rule space.

    Accepts a bare integer ("4009890390") or a catalog id ("R9059",
    FNV-1a over the exact string bytes -- the same algorithm as
    rule_loader.zig hashRuleId, cross-pinned with Go and the contract
    suite). Raises ValueError on empty/unparseable input.
    """
    text = (value or "").strip()
    if not text:
        raise ValueError("empty rule id")
    try:
        number = int(text, 0)
        if number < 0:
            raise ValueError("negative rule id")
        return number
    except ValueError:
        pass
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


PIPE_LATENCY_ROUNDS_DEFAULT = 20
PIPE_LATENCY_ROUNDS_MAX = 100


def pipe_latency_probe(rounds: int = PIPE_LATENCY_ROUNDS_DEFAULT) -> Dict[str, Any]:
    """Bounded control-pipe latency probe (EVT-167).

    N system.health round-trips through the budgeted retry path,
    reporting attempts/ok plus p50/p99/max over the successful ones.
    This is a latency SAMPLE, not a throughput flood: rounds are capped
    at 100 and the result says so. Never raises; total failure reads as
    ok=0 (unknown pipe), never fabricated timings.
    """
    try:
        n = max(1, min(int(rounds), PIPE_LATENCY_ROUNDS_MAX))
    except (TypeError, ValueError):
        n = PIPE_LATENCY_ROUNDS_DEFAULT
    samples: List[float] = []
    ok = 0
    for _ in range(n):
        start = time.perf_counter()
        try:
            reply = query_control("system.health", {})
        except Exception:
            reply = None
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if isinstance(reply, dict) and reply:
            ok += 1
            samples.append(elapsed_ms)
    ordered = sorted(samples)
    def _pct(p: float) -> Optional[float]:
        if not ordered:
            return None
        idx = min(len(ordered) - 1, int(p * len(ordered)))
        return ordered[idx]
    return {
        "command": "iptest",
        "rounds_requested": rounds,
        "rounds": n,
        "capped": n != rounds,
        "ok": ok,
        "failed": n - ok,
        "p50_ms": _pct(0.50),
        "p99_ms": _pct(0.99),
        "max_ms": ordered[-1] if ordered else None,
        "note": "bounded latency sample, not a flood; p99 over successful rounds only",
    }


# The daemon page budget is authoritative; these only bound the client loop.
FORENSIC_PAGE_LIMIT_CAP = 1000
FORENSIC_PAGE_CAP = 64


def query_forensic_records(
    limit: int = 100,
    *,
    source: Optional[int] = None,
    payload_prefix: Optional[str] = None,
    after: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Collect forensic records across byte-budgeted control pages.

    Every daemon page is bounded so one response fits in a single control
    message, and the response reports `truncated` plus a `next_after` cursor.
    Following that cursor keeps a large result set complete instead of
    returning a silently short list or failing the transport.

    The merged document carries `pages` and the final `truncated` state, so a
    caller can always distinguish "complete result set" from "budget or page
    cap exhausted, more records may remain".
    """
    requested = max(1, min(int(limit), FORENSIC_PAGE_LIMIT_CAP))
    collected: List[Dict[str, Any]] = []
    merged: Optional[Dict[str, Any]] = None
    cursor: Optional[int] = max(0, int(after)) if after is not None else None
    pages = 0

    while pages < FORENSIC_PAGE_CAP:
        page_payload: Dict[str, Any] = {
            "limit": max(1, min(requested - len(collected), FORENSIC_PAGE_LIMIT_CAP)),
        }
        if source is not None:
            page_payload["source"] = int(source)
        if payload_prefix:
            page_payload["payload_prefix"] = payload_prefix
        if cursor is not None:
            page_payload["after"] = cursor

        document = query_control("forensics.list", payload=page_payload)
        if document is None:
            return None
        pages += 1
        if merged is None:
            merged = dict(document)

        records = document.get("records")
        if isinstance(records, list):
            collected.extend(item for item in records if isinstance(item, dict))

        if not document.get("truncated"):
            merged["records"] = collected
            merged["records_returned"] = len(collected)
            merged["pages"] = pages
            merged["truncated"] = False
            merged["next_after"] = None
            return merged

        next_after = document.get("next_after")
        if next_after is None:
            # Truncated without a cursor cannot be continued; report it as an
            # incomplete result set rather than pretending it is complete.
            break
        cursor = int(next_after)
        if not records or len(collected) >= requested:
            break

    if merged is None:
        return None
    merged["records"] = collected
    merged["records_returned"] = len(collected)
    merged["pages"] = pages
    merged["truncated"] = True
    merged["next_after"] = cursor
    return merged


def _udp_listener_pids(port: int):
    """PIDs listening on a UDP port (any local interface), Windows only.

    Returns None when the scan itself is unavailable (non-Windows, netstat
    missing), [] when nothing listens. Read-only: netstat never mutates.
    """
    if sys.platform != "win32":
        return None
    import subprocess
    try:
        proc = subprocess.run(
            ["netstat", "-ano", "-p", "UDP"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    pids = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        # UDP    127.0.0.1:9999    *:*    1234
        if len(parts) >= 4 and parts[0].upper() == "UDP" \
                and parts[1].endswith(":%d" % port):
            try:
                pids.add(int(parts[-1]))
            except ValueError:
                continue
    return sorted(pids)


def _process_identity(pid: int):
    """(image name, command line) of a PID. Read-only; empty strings when
    the process is not visible to the caller.

    Uses wmic where present (fast) with a PowerShell CIM fallback (wmic
    was removed from current Windows 11 builds).
    """
    if sys.platform != "win32":
        return "", ""
    import subprocess
    try:
        proc = subprocess.run(
            ["wmic", "process", "where", "ProcessId=%d" % pid,
             "get", "Name,CommandLine", "/format:value"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        proc = None
    name, cmd = "", ""
    if proc is not None and proc.returncode == 0:
        for line in proc.stdout.splitlines():
            line = line.strip().strip("\x00")
            if line.startswith("Name="):
                name = line[len("Name="):].strip()
            elif line.startswith("CommandLine="):
                cmd = line[len("CommandLine="):].strip()
    if not cmd:
        try:
            probe = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "(Get-CimInstance Win32_Process -Filter 'ProcessId=%d' | "
                 "ForEach-Object { $_.Name + '||' + $_.CommandLine })" % pid],
                capture_output=True, text=True, timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            probe = None
        if probe is not None and probe.returncode == 0 and "||" in probe.stdout:
            name, _, cmd = probe.stdout.strip().partition("||")
            name, cmd = name.strip(), cmd.strip()
    return name, cmd


def detect_foreign_udp_listener(port, expect_markers, corroborate=None):
    """Classify listeners on an owned UDP channel (GAP-010, read-only).

    expect_markers: substrings identifying the legitimate owner (e.g. the
    brain script name). A listener whose command line contains none of
    them is FOREIGN (possibly orphaned).

    An invisible command line proves nothing either way. The supervisor on
    this host runs the brain as SYSTEM in session 0, where its command line
    is unreadable to an unelevated caller, so calling that FOREIGN raised a
    red gate for a healthy brain. When the caller supplies `corroborate`, an
    invisible owner is put to that test (for the brain: a schema-correct
    HEALTH reply from the listener's own pid) and reported OWNED only when
    it answers; otherwise it stays FOREIGN with the reason recorded, never
    silently cleared. Returns finding dicts.
    """
    if corroborate is None:
        corroborate = lambda _pid: False
    pids = _udp_listener_pids(port)
    if pids is None:
        return [{"port": port, "pid": None, "status": "UNKNOWN",
                 "detail": "listener scan unavailable on this platform"}]
    findings = []
    for pid in pids:
        name, cmd = _process_identity(pid)
        if cmd and any(m.lower() in cmd.lower() for m in expect_markers):
            status, detail = "OWNED", (name or "owned process")
        elif not cmd:
            if corroborate(pid):
                status = "OWNED"
                detail = ("%s; ownership corroborated by the listener's own "
                          "schema-correct reply" % (name or "process"))
            else:
                status = "FOREIGN"
                detail = "command line not visible; pid %d (%s)" % (pid, name or "unknown image")
        else:
            status = "FOREIGN"
            detail = "pid %d (%s) does not match the expected owner" % (pid, name or "unknown image")
        findings.append({"port": port, "pid": pid, "status": status,
                         "process": name, "command_excerpt": cmd[:160],
                         "detail": detail})
    if not findings:
        findings.append({"port": port, "pid": None, "status": "CLEAR",
                         "detail": "no listener"})
    return findings


def diagnose_endpoint_ownership():
    """Owned-endpoint census for `aegisctl diagnose` (GAP-010, read-only).

    Checks the brain channel (UDP 9999, owner: the brain script) plus the
    control-pipe responder identity. Never kills, restarts, or otherwise
    touches any process: detection only.
    """
    def _brain_listener_corroborates(pid) -> bool:
        """EVT-156 identity test: the brain answers HEALTH itself."""
        health = _udp_health(BRAIN_UDP_PORT)
        return isinstance(health, dict) and health.get("pid") == pid

    findings = []
    for label, port, markers in (("brain channel", 9999, ("windows_brain.py", "brain/")),):
        for found in detect_foreign_udp_listener(port, markers, _brain_listener_corroborates):
            found = dict(found)
            found["endpoint"] = label
            findings.append(found)
    try:
        health = _query_daemon_retry("system.health")
    except Exception:
        health = None
    if isinstance(health, dict):
        findings.append({"endpoint": "control pipe", "name": "aegis_control",
                         "status": "REACHABLE", "pid": health.get("pid"),
                         "detail": "responder state %s" % health.get("state")})
    else:
        findings.append({"endpoint": "control pipe", "name": "aegis_control",
                         "status": "UNREACHABLE", "pid": None,
                         "detail": "no daemon answered the health query"})
    foreign = sum(1 for f in findings if f.get("status") == "FOREIGN")
    return {"findings": findings, "foreign_count": foreign}


# Cache for the endpoint census: netstat + identity lookups cost real
# subprocess time, so long-lived consumers (TUI loop, WEB polling) reuse a
# bounded-stale census instead of rescanning per health call. CLI diagnose
# calls diagnose_endpoint_ownership() directly for a fresh census.
_ENDPOINT_OWNERSHIP_TTL_S = 60.0
_endpoint_ownership_cache = {"at": 0.0, "value": None}


def _reset_endpoint_ownership_cache() -> None:
    """Clear the census cache (tests use this for determinism)."""
    _endpoint_ownership_cache["at"] = 0.0
    _endpoint_ownership_cache["value"] = None


def get_endpoint_ownership_cached() -> Dict[str, Any]:
    """Endpoint census, at most _ENDPOINT_OWNERSHIP_TTL_S old."""
    now = time.monotonic()
    cached = _endpoint_ownership_cache["value"]
    if cached is not None and (now - _endpoint_ownership_cache["at"]) < _ENDPOINT_OWNERSHIP_TTL_S:
        return cached
    fresh = diagnose_endpoint_ownership()
    _endpoint_ownership_cache["at"] = now
    _endpoint_ownership_cache["value"] = fresh
    return fresh


def summarize_endpoint_ownership(census: Dict[str, Any]) -> Dict[str, Any]:
    """Collapse a census to health-payload shape (GAP-010, additive).

    Worst status wins, FOREIGN over UNKNOWN over CLEAR; the pipe entry is
    informational (daemon liveness already has its own fields). Only UDP
    channel findings drive the status.
    """
    worst, foreign = "CLEAR", 0
    for found in census.get("findings", []):
        if found.get("endpoint") == "control pipe":
            continue
        if found.get("status") == "FOREIGN":
            worst, foreign = "FOREIGN", foreign + 1
        elif found.get("status") == "UNKNOWN" and worst == "CLEAR":
            worst = "UNKNOWN"
    return {"status": worst, "foreign_count": foreign,
            "findings": census.get("findings", [])}


def _daemon_counters_or_synthesized(daemon_health: Dict[str, Any],
                                    synthesized: Dict[str, int]) -> Dict[str, int]:
    """Prefer daemon-owned counters, fall back to the synthesis honestly.

    CTRL-SHIM-150: since CTRL-HEALTH-115 the daemon emits RUNTIME_CONTRACT
    §4.1 counters itself. Use them verbatim when all four are present
    non-negative ints; otherwise (pre-slice daemons, malformed values)
    use the caller-supplied data_plane synthesis. Never merged per-field:
    a half-present daemon object must not produce a half-synthesized one.
    """
    raw = daemon_health.get("counters")
    if isinstance(raw, dict):
        keys = ("in_events", "out_events", "errors", "dropped")
        vals = []
        for key in keys:
            val = raw.get(key)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                break
            vals.append(val)
        else:
            return dict(zip(keys, vals))
    return dict(synthesized)


def _daemon_data_integrity(daemon_health: Dict[str, Any]) -> Dict[str, int]:
    """Project validated ingress-loss counters from daemon health.

    Older daemon builds do not emit this additive object. Preserve that as
    an empty mapping, and omit malformed/unknown individual counters rather
    than turning them into misleading zeroes.
    """
    raw = daemon_health.get("data_integrity")
    if not isinstance(raw, dict):
        return {}
    keys = (
        "queue_dropped_total",
        "nose_frames_rejected",
        "nose_frames_dropped",
        # issue #44: diagnostic subsets of the total. Projected for operators,
        # never added to host_soak_check.LOSS_COUNTERS (that would double-count).
        "nose_frames_dropped_framing",
        "nose_frames_dropped_midframe",
        "nose_frames_dropped_shape",
        "nose_frames_dropped_capacity",
        "nose_pipe_errors",
        # OBSERVABILITY-001 (issue #44): defensive pipeline counter, currently
        # 0 because processEvent is infallible. Older daemons omit it; the
        # projection stays without the field rather than fabricating a zero.
        "pipeline_processing_errors",
        "minifilter_ring_dropped",
        "minifilter_pipeline_dropped",
        # LOSS-BUDGET-001: additive; older daemons omit it and the projection
        # simply stays without the field, which is why it is not defaulted to 0.
        "loss_budget",
        # OBSERVABILITY-001: additive. shed_overload is a budgeted policy
        # outcome (reported, never a degradation trigger). process_generation_ms
        # pins counter-reset semantics to one daemon process generation.
        "shed_overload",
        "process_generation_ms",
    )
    projected: Dict[str, int] = {}
    for key in keys:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        projected[key] = value
    return projected


def _daemon_detector_degradation(daemon_health: Dict[str, Any]) -> Dict[str, int]:
    """Project detector allocation-failure counters without fabricating zeros.

    P4-F6: these are detection-degradation signals, not event loss. A separate
    object keeps them out of `data_integrity`, `data_loss_observed` and the
    soak tool's loss counters. Older daemons omit the object entirely.
    """
    raw = daemon_health.get("detector_degradation")
    if not isinstance(raw, dict):
        return {}
    keys = (
        "correlator_errors",
        "anomaly_detector_errors",
        "threat_tracker_errors",
    )
    projected: Dict[str, int] = {}
    for key in keys:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        projected[key] = value
    return projected


def _daemon_resources(daemon_health: Dict[str, Any]) -> Dict[str, Any]:
    """Project the additive sampled resources block from daemon health.

    RESOURCE-TELEMETRY-001. cpu_percent is a float OR null (null = no previous
    sample, never coerce to 0.0); byte fields and sampled_at_ms are non-negative
    ints. A missing/malformed block stays empty rather than inventing a gauge.
    """
    raw = daemon_health.get("resources")
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, Any] = {}
    for key in ("available", "seeded"):
        value = raw.get(key)
        if isinstance(value, bool):
            out[key] = value
    for key in ("working_set_bytes", "private_bytes", "sampled_at_ms"):
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        # sampled_at_ms == 0 is the producer's "no sample yet" sentinel.
        if key == "sampled_at_ms" and value == 0:
            continue
        out[key] = value
    if "cpu_percent" in raw:
        value = raw["cpu_percent"]
        if value is None:
            out["cpu_percent"] = None
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            fvalue = float(value)
            if math.isfinite(fvalue) and fvalue >= 0.0:
                out["cpu_percent"] = fvalue
    return out


def get_health_payload() -> Dict[str, Any]:
    """Get the health check payload conforming to RUNTIME_CONTRACT.md §4.1.

    This is the single source of truth for the HEALTH probe response,
    used by the supervisor and the CLI/TUI/WEB health displays.
    """
    import os

    daemon_health = _query_daemon_retry("system.health")
    if daemon_health is not None:
        subsystem_payload = {
            item.get("name", "unknown"): {
                "state": item.get("state", "STOPPED"),
                "pid": item.get("pid") or None,
                "version": item.get("version", "unknown"),
                "last_event_ms": item.get("last_event_ms", 0),
                "error": item.get("error"),
            }
            for item in daemon_health.get("subsystems", [])
            if isinstance(item, dict)
        }
        # Normalize state/PID through the common subsystem status view.  In
        # production get_all_status() delegates to the daemon first, while
        # tests and diagnostic callers may provide an explicit snapshot.  Use
        # that normalized view for the identity fields shown to operators;
        # retain daemon-owned version/error/last-event metadata below.
        status_snapshot = get_all_status()
        status_by_name = {
            name: (is_running, pid)
            for name, is_running, pid in status_snapshot
        }
        for name, (is_running, pid) in status_by_name.items():
            if name not in subsystem_payload:
                subsystem_payload[name] = {
                    "state": "RUNNING" if is_running else "STOPPED",
                    "pid": pid,
                    "version": "unknown",
                    "last_event_ms": 0,
                    "error": None,
                }
            else:
                subsystem_payload[name]["state"] = "RUNNING" if is_running else "STOPPED"
                subsystem_payload[name]["pid"] = pid
        pep_ready = any(
            name in {"rust_pep", "pep"} and data["state"] in {"RUNNING", "READY"}
            for name, data in subsystem_payload.items()
        )
        tier3_status = subsystem_payload.get("tier3", {})
        tier3_ready = isinstance(tier3_status, dict) and tier3_status.get("state") in {"RUNNING", "READY"}
        tier3_diagnostics = _tier3_artifact_diagnostics()
        tier3_diagnostics["dependency_ready"] = tier3_ready and not bool(tier3_status.get("error"))
        capabilities = daemon_health.get("capabilities", {})
        if not isinstance(capabilities, dict):
            capabilities = {}
        tier3_diagnostics["provider_ready"] = tier3_diagnostics["dependency_ready"] and bool(
            capabilities.get("wfp", False)
        )
        # Production is permanently detection-only. Keep technical provider
        # readiness visible without projecting it as a host effect capability.
        tier3_diagnostics["provider_capable"] = tier3_diagnostics["provider_ready"] and tier3_ready
        tier3_diagnostics["host_effect_capable"] = False
        computed_state, computed_degraded = compute_health_state()
        # The daemon is authoritative for the current canonical subsystem
        # names and worker postconditions. The legacy compute_health_state()
        # compatibility list still contains names such as capture/etw/fim;
        # using its count alone can produce the contradictory READY+degraded
        # result even when every daemon worker is ready.
        worker_payload = daemon_health.get("workers", {})
        if not isinstance(worker_payload, dict):
            worker_payload = {}
        required_workers = (
            "pipeline_ready",
            "sensor_ready",
            "nose_ready",
            "etw_ready",
            "fim_ready",
            "registry_ready",
        )
        workers_ready = all(bool(worker_payload.get(name, False)) for name in required_workers)
        canonical_subsystems_ready = bool(subsystem_payload) and all(
            data.get("state") in {"RUNNING", "READY"} and not data.get("error")
            for data in subsystem_payload.values()
        )
        daemon_runtime_ready = (
            daemon_health.get("runtime_state") == "RUNNING"
            and workers_ready
            and canonical_subsystems_ready
            and tier3_diagnostics["artifact_present"]
            and tier3_diagnostics["provider_ready"]
        )
        if daemon_runtime_ready and computed_state != "FAILED":
            computed_state, computed_degraded = "RUNNING", False
        data_plane = daemon_health.get("data_plane", {})
        if not isinstance(data_plane, dict):
            data_plane = {}
        nose_frames_read = int(data_plane.get("nose_frames_read", 0) or 0)
        nose_frames_submitted = int(data_plane.get("nose_frames_submitted", 0) or 0)
        nose_frames_dropped = int(data_plane.get("nose_frames_dropped", 0) or 0)
        nose_pipe_errors = int(data_plane.get("nose_pipe_errors", 0) or 0)
        exactly_once = {
            "last_event_id": int(data_plane.get("nose_last_event_id", 0) or 0),
            "duplicate_event_ids": int(data_plane.get("nose_duplicate_event_ids", 0) or 0),
            "non_monotonic_event_ids": int(data_plane.get("nose_non_monotonic_event_ids", 0) or 0),
        }
        workers = daemon_health.get("workers", {})
        if not isinstance(workers, dict):
            workers = {}
        workers = dict(workers)
        workers["failure_reasons"] = decode_worker_failure_mask(workers.get("failure_mask", 0))
        # The daemon response is the source of runtime counters, but the
        # control API must expose the same health decision used by the health
        # contract.  Do not let a stale/optimistic daemon state promote a
        # failed or degraded runtime to RUNNING.  A failed overall state also
        # cannot advertise Tier-3 readiness.
        effective_state = computed_state
        effective_degraded = computed_degraded
        # The daemon owns both runtime lifecycle and operational health. Its
        # lifecycle can remain RUNNING while the health contract is degraded
        # by data loss; never let that lifecycle value promote a degraded
        # health result to RUNNING in the control API.
        daemon_runtime_state = str(
            daemon_health.get("runtime_state", daemon_health.get("state", "DEGRADED"))
        ).upper()
        daemon_health_state = str(daemon_health.get("state", daemon_runtime_state)).upper()
        daemon_degraded = bool(daemon_health.get("degraded", False))
        # CLI-STATE-001 / P4-RUNTIME-TRUTH / P4-F7: the daemon owns two states.
        # `state` is the health contract, computed from live facts (workers,
        # subsystems, cumulative data loss). `runtime_state` is the lifecycle
        # state machine: src/daemon.zig re-samples it every 5 s via
        # reconcileLifecycle with `fresh_loss_observed` (loss since the previous
        # poll), while health uses the cumulative loss budget. They can
        # disagree in either direction. Both directions are named below; the
        # merge stays fail-closed (a degraded surface never promotes).
        state_machine_disagrees = (
            daemon_runtime_state == "DEGRADED"
            and daemon_health_state == "RUNNING"
            and not daemon_degraded
            and workers_ready
            and canonical_subsystems_ready
        )
        # Opposite direction of the same gap: health still DEGRADED from a
        # cumulative loss budget while the 5 s lifecycle sample is RUNNING.
        health_state_disagrees = (
            daemon_runtime_state == "RUNNING"
            and daemon_health_state == "DEGRADED"
            and not daemon_degraded
        )
        if "FAILED" in {computed_state, daemon_runtime_state, daemon_health_state}:
            effective_state = "FAILED"
        elif daemon_runtime_state in {"STOPPED", "STOPPING", "STARTING"}:
            effective_state = daemon_runtime_state
        elif daemon_runtime_state == "DEGRADED" or daemon_health_state == "DEGRADED" or daemon_degraded:
            effective_state = "DEGRADED"
        effective_degraded = effective_degraded or daemon_degraded
        if daemon_runtime_state != "RUNNING":
            effective_degraded = True
        effective_tier3_ready = tier3_ready and effective_state != "FAILED"
        shield_status = subsystem_payload.get("rust_pep", subsystem_payload.get("pep", {}))
        if not isinstance(shield_status, dict):
            shield_status = {}
        shield_running = shield_status.get("state") in {"RUNNING", "READY"}
        shield_wfp_ready = shield_running and bool(capabilities.get("wfp", False))
        rust_shield = {
            "state": "READY" if shield_running else "STOPPED",
            "pep_ready": shield_running,
            "policy_authority": shield_running,
            "provider_ready": shield_wfp_ready,
            "provider_capable": shield_wfp_ready,
            "host_effect_capable": False,
            "wfp": "READY" if shield_wfp_ready else "UNAVAILABLE",
            "error": None if shield_running else "rust_shield_not_ready",
        }
        # P4-RUNTIME-TRUTH: Rust PEP is the canonical DETECTION-ONLY policy
        # evaluation authority. It mints evidence receipts; it never requests
        # a host effect (AUTHORITY_MAP.json, RETIRE-HOST-EFFECT-001). Keep the
        # old rust_shield projection only as a compatibility alias — it is not
        # a second subsystem/process.
        rust_pep = dict(rust_shield)
        rust_pep["canonical"] = True
        rust_pep["authority"] = "detection_only_policy_authority"
        rust_pep["authority_model"] = "DETECTION_ONLY_NO_HOST_EFFECT"
        rust_shield["canonical"] = False
        rust_shield["alias_of"] = "rust_pep"
        return {
            "component": daemon_health.get("component", "core"),
            "canonical_detection_policy_authority": "rust_pep",
            "authority_model": "DETECTION_ONLY_NO_HOST_EFFECT",
            "compatibility_aliases": {"rust_shield": "rust_pep"},
            "state": effective_state,
            "runtime_state": daemon_health.get("runtime_state", daemon_health.get("state", "DEGRADED")),
            "state_machine_state": daemon_runtime_state,
            "state_machine_disagrees": state_machine_disagrees,
            "health_state_disagrees": health_state_disagrees,
            "rules_loaded": int(daemon_health.get("rules_loaded", 0) or 0),
            "policies_loaded": int(daemon_health.get("policies_loaded", 0) or 0),
            # CLI-SHOW-158: forward the daemon traffic gauges for operator
            # displays (absent on pre-slice daemons reads as 0, matching the
            # legacy .get(key, 0) convention downstream).
            "packets_captured": int(daemon_health.get("packets_captured", 0) or 0),
            "flows_active": int(daemon_health.get("flows_active", 0) or 0),
            # FE-DEF-095a: daemon-owned DEFCON passthrough (control/defcon.zig
            # via healthJson). Invalid shapes become None so UIs fall back
            # to their local evidence ladder instead of rendering garbage.
            "defcon_level": daemon_health.get("defcon_level") if isinstance(daemon_health.get("defcon_level"), int) else None,
            "defcon_label": daemon_health.get("defcon_label") if isinstance(daemon_health.get("defcon_label"), str) else None,
            # DEFCON-SEVERITY-001: the ladder's own inputs, so a UI can explain
            # the level instead of implying event volume is threat. Absent on
            # older daemons (None, never a fabricated zero).
            "defcon_critical": daemon_health.get("defcon_critical") if isinstance(daemon_health.get("defcon_critical"), int) else None,
            "defcon_high": daemon_health.get("defcon_high") if isinstance(daemon_health.get("defcon_high"), int) else None,
            "defcon_medium": daemon_health.get("defcon_medium") if isinstance(daemon_health.get("defcon_medium"), int) else None,
            "pid": daemon_health.get("pid"),
            "version": daemon_health.get("version", PRODUCT_VERSION),
            "uptime_ms": daemon_health.get("uptime_ms", 0),
            "last_event_ms": int(daemon_health.get("last_event_ms", 0) or max((v["last_event_ms"] for v in subsystem_payload.values()), default=0)),
            # CTRL-SHIM-150: the daemon owns the RUNTIME_CONTRACT 4.1 shape
            # since CTRL-HEALTH-115, so prefer its counters verbatim. Fall
            # back to the data_plane synthesis only for pre-slice daemons
            # (or malformed values), never silently, never merged.
            "counters": _daemon_counters_or_synthesized(
                daemon_health,
                {"in_events": nose_frames_read,
                 "out_events": nose_frames_submitted,
                 "errors": nose_pipe_errors,
                 "dropped": nose_frames_dropped},
            ),
            "subsystems": subsystem_payload,
            "tier3": {
                **tier3_diagnostics,
                "ready": effective_tier3_ready,
                "state": "READY" if effective_tier3_ready else "STOPPED",
            },
            "rust_pep": rust_pep,
            "rust_shield": rust_shield,
            "deps": [{"name": name, "state": data["state"]} for name, data in subsystem_payload.items()],
            "degraded": effective_degraded,
            "capabilities": daemon_health.get("capabilities", {}),
            "workers": workers,
            "data_plane": data_plane,
            "data_integrity": _daemon_data_integrity(daemon_health),
            # P4-F6: detection degradation is real but is not ingress loss.
            # Keep it in its own additive object on older daemons it stays {}.
            "detector_degradation": _daemon_detector_degradation(daemon_health),
            # RESOURCE-TELEMETRY-001: sampled off the hot path; additive and
            # empty on older daemons (no fabricated zero gauges).
            "resources": _daemon_resources(daemon_health),
            "endpoint_ownership": summarize_endpoint_ownership(get_endpoint_ownership_cached()),
            "exactly_once": exactly_once,
        }

    # A failed daemon query is not runtime health. PID/process inspection is
    # retained for explicit diagnostics via get_all_status(), but must not be
    # promoted to the authoritative health response. Otherwise a stale PID
    # file or an unrelated process can produce a false RUNNING/READY result.
    return _diagnostic_health_payload(
        "control daemon unavailable; subsystem data is diagnostic only"
    )


def _diagnostic_health_payload(reason: str) -> Dict[str, Any]:
    """Return an explicit degraded payload when the daemon is unreachable.

    Only the Zig daemon can attest to runtime state, counters, worker
    readiness, or PEP readiness. PID inspection remains visible as diagnostic
    context but cannot establish operational health.
    """
    subsystem_statuses = get_all_status()
    subsystem_payload = {
        name: {
            "state": "RUNNING" if is_running else "STOPPED",
            "pid": pid,
        }
        for name, is_running, pid in subsystem_statuses
    }
    return {
        "component": "control_api",
        "canonical_detection_policy_authority": "rust_pep",
        "authority_model": "DETECTION_ONLY_NO_HOST_EFFECT",
        "compatibility_aliases": {"rust_shield": "rust_pep"},
        "state": "DEGRADED",
        "pid": os.getpid(),
        "version": PRODUCT_VERSION,
        "uptime_ms": max(0, time.monotonic_ns() // 1_000_000 - _PROCESS_START_MONOTONIC_MS),
        "last_event_ms": 0,
        # CLI-SHOP-158: traffic gauges are present even when the daemon is
        # unreachable — absent reads as 0 (unknown), same convention as the
        # live path's daemon_health.get(key, 0). Machine readers gate on
        # key presence, so omitting them here breaks status --json.
        "packets_captured": 0,
        "flows_active": 0,
        "counters": {
            "in_events": 0,
            "out_events": 0,
            "errors": 0,
            "dropped": 0,
        },
        "subsystems": subsystem_payload,
        "data_integrity": {},
        "detector_degradation": {},
        "tier3": {"ready": False, "state": "UNAVAILABLE"},
        "rust_pep": {
            "state": "UNAVAILABLE",
            "canonical": True,
            "authority": "detection_only_policy_authority",
            "authority_model": "DETECTION_ONLY_NO_HOST_EFFECT",
            "pep_ready": False,
            "policy_authority": False,
            "provider_ready": False,
            "provider_capable": False,
            "host_effect_capable": False,
            "wfp": "UNAVAILABLE",
            "error": "control_daemon_unavailable",
        },
        "rust_shield": {
            "state": "UNAVAILABLE",
            "canonical": False,
            "alias_of": "rust_pep",
            "pep_ready": False,
            "policy_authority": False,
            "provider_ready": False,
            "provider_capable": False,
            "host_effect_capable": False,
            "wfp": "UNAVAILABLE",
            "error": "control_daemon_unavailable",
        },
        "deps": [
            {"name": name, "state": data["state"]}
            for name, data in subsystem_payload.items()
        ],
        "degraded": True,
        "source": "diagnostic",
        "runtime_available": False,
        "availability_error": reason,
        "workers": {"failure_reasons": []},
    }


def _tier3_artifact_diagnostics() -> Dict[str, Any]:
    """Describe Tier-3 artifact presence without attesting readiness.

    A file on disk is only an artifact signal. Dependency loading, provider
    readiness, and host-effect capability require runtime attestation and are
    therefore reported separately.
    """
    from pathlib import Path

    # TOOLS_DIR is tools/aegisctl/api; runtime artifacts live at the
    # repository root, not under tools/. The previous path made health report
    # artifact_present=false even when zig-out/bin held aegis_pep.dll.
    repo_root = REPO_ROOT
    # sec_monitor.dll is the legacy Tier-3 name. The current authority is
    # Rust PEP (aegis_pep.dll); retain both names for migration diagnostics,
    # but do not treat disk presence as runtime readiness.
    candidates = (
        repo_root / "aegis_pep.dll",
        repo_root / "zig-out" / "bin" / "aegis_pep.dll",
        repo_root / "dist" / "aegis_pep.dll",
        repo_root / "release" / "runtime" / "aegis_pep.dll",
        repo_root / "sec_monitor.dll",
        repo_root / "zig-out" / "bin" / "sec_monitor.dll",
        repo_root / "dist" / "sec_monitor.dll",
        repo_root / "release" / "runtime" / "sec_monitor.dll",
    )
    found = next((path for path in candidates if path.is_file()), None)
    return {
        "artifact_present": found is not None,
        "artifact_path": str(found) if found is not None else None,
        "dependency_ready": False,
        "provider_ready": False,
        "provider_capable": False,
        "host_effect_capable": False,
    }


def compute_health_state() -> Tuple[str, bool]:
    """Compute the actual health state from subsystem statuses.

    Returns (overall_state: str, degraded: bool) based on the
    current state of all subsystems and the Tier-3 (sec_monitor) authority.

    HEALTH-001 invariant: if Tier-3 (sec_monitor) is absent, the system
    must be DEGRADED or FAILED, never healthy/OK.
    """
    import os
    # Check Tier-3 (sec_monitor) availability using the repository's runtime
    # artifact roots.  Build output is not by itself proof of readiness; the
    # daemon's tier3 subsystem state and dependency error remain authoritative
    # for the final health decision.  This check only prevents a valid runtime
    # artifact in zig-out/bin or a release bundle from being treated as absent
    # because it is not copied to the repository root.
    tier3_loaded = _tier3_artifact_diagnostics()["artifact_present"]

    # Get subsystem statuses
    all_status = get_all_status()
    subsystem_names = ["capture", "etw", "fim", "wfp", "pep", "control"]
    ready_count = 0
    has_failed = False
    has_degraded = False

    for i, (name, is_running, pid) in enumerate(all_status):
        if name in subsystem_names:
            if is_running:
                ready_count += 1
            else:
                has_degraded = True
                if not tier3_loaded:
                    # Without Tier-3, any non-running subsystem means degraded/failed
                    has_failed = True
                # Check subsystem-specific status
                if i < len(subsystem_names):
                    pass  # status captured below

    # A sparse diagnostic snapshot can contain only Rust PEP (or another
    # runtime authority) and omit optional platform names.  If a live status
    # exists but no recognized readiness counter was observed, report
    # DEGRADED rather than STOPPED; STOPPED is reserved for an explicitly
    # quiescent runtime.
    if all_status and ready_count == 0 and not has_failed:
        has_degraded = True

    # HEALTH-001: if Tier-3 absent, system cannot be healthy
    effective_degraded = has_failed or not tier3_loaded or ready_count < len(subsystem_names)

    # Determine overall state
    if ready_count == len(subsystem_names) and tier3_loaded and not has_failed:
        overall_state = "RUNNING"
    elif ready_count > 0 and tier3_loaded and not has_failed and not has_degraded:
        overall_state = "READY"
    elif has_failed:
        overall_state = "FAILED"
    elif has_degraded or not tier3_loaded:
        overall_state = "DEGRADED"
    else:
        overall_state = "STOPPED"

    return overall_state, effective_degraded


def verify_authority_invariant() -> bool:
    """Verify that the Rust PEP is the sole enforcement authority.

    Static source checks (both must hold):
    1. No Zig module calls privileged WFP/bridge mutation directly
       (wfp_ioctl.block_ip/unblock_ip, Fwpm*, aegis_bridge_block_ip).
    2. shield/ contains no WFP/mutation surface, and no Zig module links
       shield symbols (sec_monitor/aegis_shield_* FFI).

    Comment lines are stripped before matching so documentation cannot
    hide (or fake) a call site. Returns True if the invariant holds.
    """
    import re

    def code_text(path: Path) -> str:
        try:
            lines = []
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                lines.append(line.split("//", 1)[0])
            return "\n".join(lines)
        except Exception:
            return ""

    # Check 1: No privileged WFP calls in src/ (code, not comments).
    wfp_privileged_patterns = [
        r"\bwfp_ioctl\.(?:block_ip|unblock_ip)\s*\(",
        r"\bFwpmEngineOpen\w*\s*\(",
        r"\bFwpmFilterAdd\w*\s*\(",
        r"\baegis_bridge_block_ip\s*\(",
    ]
    # Fail-closed stubs whose entire body refuses mutation.
    check1_allowlist = {"wfp_production.zig"}

    src_dir = REPO_ROOT / "src"
    if src_dir.exists():
        for path in src_dir.rglob("*.zig"):
            if path.name in check1_allowlist:
                continue
            text = code_text(path)
            for pat in wfp_privileged_patterns:
                if re.search(pat, text):
                    return False

    # Check 2a: shield/ itself must not grow a WFP/mutation surface.
    shield_mutation_patterns = [
        r"Wfp|FWPM|Fwpm",
        r"DeviceIoControl|CreateFileW?|WriteFile",
        r"block_flow|unblock_filter|BLOCK_FLOW",
    ]
    shield_dir = REPO_ROOT / "shield" / "src"
    if shield_dir.exists():
        for path in shield_dir.rglob("*.rs"):
            text = code_text(path)
            for pat in shield_mutation_patterns:
                if re.search(pat, text):
                    return False

    # Check 2b: no Zig module links shield symbols. Sole exception is
    # the DynLib-only loader (SHIELD-WIRE-123), allowlisted by filename
    # exactly like the pep_bindings exception model: runtime lookup,
    # never a link-time extern, advisory use only.
    shield_link_patterns = [
        r'extern\s+"sec_monitor"',
        r"\baegis_shield_\w+\s*\(",
        r"sec_monitor\.dll",
    ]
    check2b_allowlist = {"shield_screen.zig"}
    if src_dir.exists():
        for path in src_dir.rglob("*.zig"):
            if path.name in check2b_allowlist:
                continue
            text = code_text(path)
            for pat in shield_link_patterns:
                if re.search(pat, text):
                    return False

    return True
