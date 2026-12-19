"""Read-mostly AEGIS operator dashboard.

The web layer is deliberately thin. It queries the Zig control plane through
``control_api`` and never infers a host block from a log line or policy action.
Confirmed blocking is displayed only when an EnforcementReceipt validates.

Read projections (read-only):
  * control plane  - health / enforcement / metrics / forensics / incident
                     counters, queue.stats (kernel sensor blocks), and the
                     kernel record pages (forensics.list by canonical
                     source: 1 wfp_sensor, 14 file_sensor)
  * evidence log   - logs/aegis_core.ndjson (canonical event records, same
                     data path as the desktop dashboard)
  * rule config    - configs/Rules.json

Rule edits, rule and policy reloads, and sensor rebinding are separate
role-gated admin operations that pass through the control plane. The dashboard
does not authorize host effects: Rust PEP is detection/evidence-only, and host
effects are unavailable in the current product scope.
"""
from __future__ import annotations

# CAPABILITY-MAP-001: the console's action surface is generated from
# `capabilities.CAPABILITIES`, whose rows name the exact `aegisctl` command an
# operator would type. A UI action that has no CLI behind it is a bug, and the
# suite pins that (tests/tools/test_web_dashboard.py).

import json
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import subprocess
import sys

from flask import Flask, Response, jsonify, render_template_string, request

from ..client import AegisClient
from . import capabilities

from ..api.control_api import (
    bridge_diagnostic,
    get_health_payload,
    load_rules,
    query_control,
    verify_authority_invariant,
)
from ..components import components_status
# FP-FEEDBACK-001: advisory local-only count, never a detection input.
from .. import fp_feedback
from ..contracts import (
    CONFIRMED_BLOCK_STATUS,
    CONFIRMED_EFFECT_STATUSES,
    CONFIRMED_QUARANTINE_STATUS,
    incident_from_record,
    project_operator_state,
)

app = Flask(__name__)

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
app.config["JSON_SORT_KEYS"] = False

REPO_ROOT = Path(__file__).resolve().parents[3]
# ROOT-CAUSE-SOAK-FAIL-C01E809-20261130: the service now writes an absolute
# path outside the system tree (D:\AEGIS\logs). The feed resolves newest-wins
# at import so every view renders the live log, never a stale default.
SERVICE_EVIDENCE_LOG = Path(r"D:\AEGIS\logs\aegis_core.ndjson")


def _select_evidence_log(candidates: list[Path]) -> Path:
    """Newest existing candidate wins; last candidate is the fallback."""
    best: Path | None = None
    best_mtime = -1.0
    for path in candidates:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if mtime > best_mtime:
            best, best_mtime = path, mtime
    if best is not None:
        return best
    return candidates[-1]


EVIDENCE_LOG = _select_evidence_log(
    [SERVICE_EVIDENCE_LOG, REPO_ROOT / "logs" / "aegis_core.ndjson"]
)
# ALERT-FILE-001: local file-only alerts. Same newest-wins resolution as the
# evidence log; read-only tail on the loopback dashboard, never a writer.
SERVICE_ALERT_LOG = Path(r"D:\AEGIS\logs\alerts.ndjson")
ALERT_LOG = _select_evidence_log(
    [SERVICE_ALERT_LOG, REPO_ROOT / "logs" / "alerts.ndjson"]
)
# REL-GATE-VIEW-001: read-only projection of the release gate board and the
# 24h soak progress the owner's monitor writes. The dashboard never writes
# any of these files and never touches the running services.
RELEASE_STATUS_PATH = REPO_ROOT / "release" / "release-status.json"
SOAK_EVIDENCE_ROOT = REPO_ROOT / "admin-evidence"
SOAK_CHECK_GLOB = "e5-soak-*/check-*.json"
FEED_LIMIT = 50
FEED_SCAN_BYTES = 262_144
# Statuses that may only be shown when a receipt validates; anything else
# from a log line is a decision label, not a confirmed host effect.
ENFORCEMENT_CLAIM_STATUSES = (
    {"ENFORCED", "BLOCKED"} | set(CONFIRMED_EFFECT_STATUSES)
)


def _read(command: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    result = query_control(command, payload or {})
    return result if isinstance(result, dict) else {}


AEGISCTL = REPO_ROOT / "tools" / "aegisctl.py"

#: Fields a rule may carry. The console forwards only these to the CLI, so a
#: stray key from a browser cannot reach configs/Rules.json.
RULE_FIELDS = (
    "rule_id",
    "name",
    "category",
    "layer",
    "severity",
    "action",
    "match_pattern",
    "regex_pattern",
    "fast_pattern",
    "description",
    "target_ports",
    "target_protocols",
)


def _run_cli(args: list[str], timeout: float = 45.0) -> dict[str, Any]:
    """Run one `aegisctl` command exactly as an operator would.

    The console never reimplements rule validation, file writes or reloads:
    it shells out to the same entry point, so the dashboard and the terminal
    cannot drift into two behaviours.
    """
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell, repo paths
            [sys.executable, str(AEGISCTL), *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 - surface, never invent success
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {
        "ok": proc.returncode == 0,
        "exit": proc.returncode,
        "cli": "aegisctl " + " ".join(args[:3]),
        "stdout": (proc.stdout or "")[-4000:],
        "stderr": (proc.stderr or "")[-2000:],
    }


def _admin_gate(cli_hint: str) -> dict[str, Any] | None:
    """Return a refusal document, or None when this session may act.

    The daemon enforces roles on the impersonated token; the console refuses
    early with the same reason so an operator is never shown a button that
    would fail after a click.
    """
    if capabilities.is_elevated():
        return None
    return {
        "ok": False,
        "error": "elevation_required",
        "role": "read",
        "message": (
            "This action changes runtime state and needs an elevated console "
            "session. Run the same command from an administrator shell."
        ),
        "cli": cli_hint,
    }


def _clean_rule(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    return {k: raw[k] for k in RULE_FIELDS if raw.get(k) not in (None, "")}


def _bind_sensor(iface: str) -> dict[str, Any]:
    """Ask the control plane to rebind acquisition. The daemon decides.

    A refusal (insufficient privilege, unknown adapter) is a result, never an
exception the UI turns into a silent success.
    """
    try:
        result = AegisClient().send("sensor.bind", {"iface": iface})
    except Exception as exc:  # noqa: BLE001 - surface the daemon's own reason
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return result if isinstance(result, dict) else {"ok": False, "error": "empty response"}


def _record_to_incident(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize one evidence-log record without inventing enforcement.

    A record whose enforcement_status says 'enforced' but whose receipt
    fields do not validate is downgraded to PEP_UNVERIFIED: the UI must
    never render ENFORCED from an action label or log line alone.
    """
    receipt: dict[str, Any] | None = None
    if str(raw.get("enforcement_status", "")).lower() == "enforced":
        receipt = {key: raw.get(key) for key in ("filter_id", "request_id", "event_id", "trace_id", "audit_id") if raw.get(key)}
        # BE-EVI-097: the daemon writer emits the full receipt set
        # (policy_id/decision/provider); forward it so receipt_valid can
        # actually hold. Without these the receipt never validates and
        # every enforced line downgrades to PEP_UNVERIFIED (correct but
        # blind — the writer now provides them).
        for key in ("policy_id", "decision", "provider", "receipt_version"):
            if raw.get(key) is not None:
                receipt[key] = raw.get(key)
        receipt["status"] = "enforced"
        receipt["host_effect_confirmed"] = bool(raw.get("host_effect_confirmed", False))
    record: dict[str, Any] = {
        "incident_id": raw.get("session_id") or raw.get("event_id", 0),
        "event_id": raw.get("event_id", 0),
        "runtime_id": raw.get("runtime_id"),
        "event_key": f"{raw.get('runtime_id') or 'legacy'}:{raw.get('event_id', 0)}",
        "source_event_id": raw.get("source_event_id"),
        "rule_id": raw.get("rule") or raw.get("rule_id", ""),
        "severity": raw.get("level") or raw.get("severity", "UNKNOWN"),
        "source": raw.get("source", "evidence_log"),
        "src_ip": raw.get("src_ip"),
        "dst_ip": raw.get("dst_ip"),
        "timestamp_ms": raw.get("ts_ms", 0),
        "status": raw.get("enforcement_status") or "observed",
        "evidence": raw.get("event", ""),
    }
    if receipt is not None:
        record["enforcement_receipt"] = receipt
    incident = incident_from_record(record)
    if not incident["receipt_valid"] and incident["status"] in ENFORCEMENT_CLAIM_STATUSES:
        incident["status"] = "PEP_UNVERIFIED"
    incident["detail"] = {
        "src_port": raw.get("src_port", 0),
        "payload_len": raw.get("payload_len", 0),
        "ruleset_version": raw.get("ruleset_version", 0),
        "session_id": raw.get("session_id", 0),
    }
    return incident


def _read_detection_feed() -> dict[str, Any]:
    """Tail the canonical evidence log (read-only).

    The control plane remains authoritative for counters and enforcement
    state; this feed shows the operator the same records the desktop
    dashboard renders.
    """
    if not EVIDENCE_LOG.is_file():
        return {"available": False, "path": str(EVIDENCE_LOG), "records": [], "total_scanned": 0}
    try:
        size = EVIDENCE_LOG.stat().st_size
        with EVIDENCE_LOG.open("rb") as handle:
            handle.seek(max(0, size - FEED_SCAN_BYTES))
            tail = handle.read()
    except OSError:
        return {"available": False, "path": str(EVIDENCE_LOG), "records": [], "total_scanned": 0}
    records: list[dict[str, Any]] = []
    total_scanned = 0
    for line in tail.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        total_scanned += 1
        records.append(_record_to_incident(raw))
    records.sort(key=lambda item: item.get("timestamp_ms") or 0)
    return {
        "available": True,
        "path": str(EVIDENCE_LOG),
        "records": records[-FEED_LIMIT:][::-1],
        "total_scanned": total_scanned,
    }


def _read_alert_feed() -> dict[str, Any]:
    """Tail the fixed-path LOCAL alert file (read-only, bounded).

    ALERT-FILE-001. The count shown by the operator comes from the daemon's
    process-lifetime `metrics.alert_file.written` counter, NOT from this
    bounded tail. Malformed lines are skipped; unknown keys are ignored.
    """
    if not ALERT_LOG.is_file():
        return {"available": False, "path": str(ALERT_LOG), "records": [], "total_scanned": 0}
    try:
        size = ALERT_LOG.stat().st_size
        with ALERT_LOG.open("rb") as handle:
            handle.seek(max(0, size - FEED_SCAN_BYTES))
            tail = handle.read()
    except OSError:
        return {"available": False, "path": str(ALERT_LOG), "records": [], "total_scanned": 0}
    records: list[dict[str, Any]] = []
    total_scanned = 0
    for line in tail.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(raw, dict) or raw.get("schema") not in {"aegis.alert.v1", "aegis.alert.v2"}:
            continue
        total_scanned += 1
        records.append({
            "event_id": raw.get("event_id"),
            "runtime_id": raw.get("runtime_id"),
            "source_event_id": raw.get("source_event_id"),
            "rule_id": raw.get("rule_id"),
            "severity": raw.get("severity"),
            "action": raw.get("action"),
            "status": raw.get("status"),
            "src_ip": raw.get("src_ip"),
            "dst_ip": raw.get("dst_ip"),
            "src_port": raw.get("src_port"),
            "dst_port": raw.get("dst_port"),
            "protocol": raw.get("protocol"),
            "trace_id": raw.get("trace_id"),
            "audit_id": raw.get("audit_id"),
            "timestamp_ms": raw.get("ts_ms", 0),
        })
    records.sort(key=lambda item: item.get("timestamp_ms") or 0)
    return {
        "available": True,
        "path": str(ALERT_LOG),
        "records": records[-FEED_LIMIT:][::-1],
        "total_scanned": total_scanned,
    }


def _severity_order(value: Any) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(value).lower(), 5)


def _confirmed_counts(records: list[dict[str, Any]]) -> tuple[int, int]:
    """Count validated host effects without folding quarantine into block."""
    blocks = sum(
        1 for r in records
        if r.get("receipt_valid") and r.get("status") == CONFIRMED_BLOCK_STATUS
    )
    quarantines = sum(
        1 for r in records
        if r.get("receipt_valid") and r.get("status") == CONFIRMED_QUARANTINE_STATUS
    )
    return blocks, quarantines


def _threat_posture(records: list[dict[str, Any]], health: dict[str, Any] | None = None) -> dict[str, Any]:
    """Presentation-only threat posture (FE-DEF-095a: daemon is the authority).

    When daemon health carries defcon_level/defcon_label (control/defcon.zig
    over daemon-owned counters), those win — even with zero evidence-log
    records, so a missing log file can never display SAFE over live
    incidents. Otherwise the legacy evidence-log ladder applies and the
    basis says so explicitly. This is NOT an enforcement claim either way.
    """
    if isinstance(health, dict):
        level = health.get("defcon_level")
        label = health.get("defcon_label")
        if isinstance(level, int) and 1 <= level <= 5 and isinstance(label, str) and label:
            confirmed_blocks, confirmed_quarantines = _confirmed_counts(records)
            # DEFCON-SEVERITY-001: the ladder's own inputs, straight from the
            # daemon, so the card can say WHY it reads what it reads instead
            # of implying that event volume is a threat level.
            inputs = {
                "critical": int(health.get("defcon_critical", 0) or 0),
                "high": int(health.get("defcon_high", 0) or 0),
                "medium": int(health.get("defcon_medium", 0) or 0),
            }
            return {
                "defcon": level,
                "label": label,
                "ladder_inputs": inputs,
                "critical": sum(1 for r in records if _severity_order(r.get("severity")) == 0),
                "high": sum(1 for r in records if _severity_order(r.get("severity")) == 1),
                "medium": sum(1 for r in records if _severity_order(r.get("severity")) == 2),
                "confirmed_blocks": confirmed_blocks,
                "confirmed_quarantines": confirmed_quarantines,
                "confirmed_effects": confirmed_blocks + confirmed_quarantines,
                "records": len(records),
                "basis": "daemon authority (control plane), not an enforcement claim",
            }
    critical = sum(1 for r in records if _severity_order(r.get("severity")) == 0)
    high = sum(1 for r in records if _severity_order(r.get("severity")) == 1)
    medium = sum(1 for r in records if _severity_order(r.get("severity")) == 2)
    confirmed_blocks, confirmed_quarantines = _confirmed_counts(records)
    confirmed = confirmed_blocks + confirmed_quarantines
    # DEFCON-SEVERITY-001: same ladder as control/defcon.zig. Raw record
    # volume is NOT an input — a quiet host whose informational rules fire
    # now and then used to read DEFCON 3 forever.
    if critical >= 10 or confirmed >= 5:
        defcon = 1
    elif critical >= 5 or high >= 25 or confirmed >= 3:
        defcon = 2
    elif critical >= 1 or high >= 5 or medium >= 25:
        defcon = 3
    elif high >= 1 or medium >= 1:
        defcon = 4
    else:
        defcon = 5
    labels = {1: "MAXIMUM", 2: "SEVERE", 3: "HIGH", 4: "ELEVATED", 5: "SAFE"}
    return {
        "defcon": defcon,
        "label": labels[defcon],
        "critical": critical,
        "high": high,
        "medium": medium,
        "confirmed_blocks": confirmed_blocks,
        "confirmed_quarantines": confirmed_quarantines,
        "confirmed_effects": confirmed,
        "records": len(records),
        "basis": "derived from evidence log, not an enforcement claim",
    }


_release_cache: dict[str, Any] = {"at": 0.0, "doc": None}
_RELEASE_TTL_S = 30.0


def _read_newest_soak_check() -> dict[str, Any]:
    """Newest soak check JSON the owner's monitor wrote (read-only).

    admin-evidence/e5-soak-*/check-*.json, newest by mtime. The soak window
    is owner-owned: this reads one small file and nothing else.
    """
    try:
        candidates = sorted(SOAK_EVIDENCE_ROOT.glob(SOAK_CHECK_GLOB), key=lambda p: p.stat().st_mtime)
    except OSError:
        return {"available": False}
    if not candidates:
        return {"available": False}
    path = candidates[-1]
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False}
    if not isinstance(raw, dict):
        return {"available": False}
    elapsed = raw.get("elapsed_hours")
    required = raw.get("required_hours")
    remaining: float | None = None
    if isinstance(elapsed, (int, float)) and isinstance(required, (int, float)):
        remaining = max(0.0, float(required) - float(elapsed))
    services = raw.get("services") if isinstance(raw.get("services"), dict) else {}
    running = sum(1 for v in services.values() if v == "RUNNING")
    return {
        "available": True,
        "check_file": path.name,
        "verdict": raw.get("verdict"),
        "soak_start": raw.get("soak_start"),
        "checked_at": raw.get("checked_at"),
        "elapsed_hours": elapsed,
        "required_hours": required,
        "remaining_hours": remaining,
        "daemon_state": raw.get("daemon_state"),
        "services_running": running,
        "services_total": len(services),
        "problems": len(raw.get("problems", []) or []),
    }


def _read_release_gates() -> dict[str, Any]:
    """Release gate board + soak progress projection (read-only, 30s cache).

    Reads release/release-status.json (current_head_board) and the newest
    soak check file. Degrades to available:false when either is missing —
    the panel shows the gap instead of guessing a gate state.
    """
    now = time.time()
    cached = _release_cache
    if cached["doc"] is not None and now - cached["at"] < _RELEASE_TTL_S:
        return cached["doc"]
    doc: dict[str, Any] = {"available": False, "source": str(RELEASE_STATUS_PATH)}
    try:
        raw = json.loads(RELEASE_STATUS_PATH.read_text(encoding="utf-8"))
        board = raw.get("current_head_board", {}) if isinstance(raw, dict) else {}
        if isinstance(board, dict) and board:
            doc = {
                "available": True,
                "source": str(RELEASE_STATUS_PATH),
                "build_source": board.get("build_source"),
                "shippable": board.get("shippable"),
                "gates_passed": board.get("gates_passed"),
                "gates_total": board.get("gates_total"),
                "gates": [
                    {"name": name, "detail": board.get(name)}
                    for name in ("release_signature", "clean_host_e5", "evidence_boundary")
                    if board.get(name) is not None
                ],
                "soak": _read_newest_soak_check(),
            }
    except (OSError, ValueError):
        pass  # degrade honestly: available stays False
    cached["at"] = now
    cached["doc"] = doc
    return doc


def _build_snapshot() -> dict[str, Any]:
    """Return one consistent read-only snapshot for all web views."""
    health = get_health_payload()
    enforcement = _read("enforcement.status")
    metrics = _read("metrics.snapshot")
    queue = _read("queue.stats")
    incident_counters = _read("incidents.list")
    forensic = _read_forensic_cached()
    feed = _read_detection_feed()
    alerts = _read_alert_feed()
    incidents = [incident_from_record(x) for x in feed["records"]]
    rules = load_rules()
    return {
        "schema": "aegis.operator.snapshot.v1",
        "timestamp_ms": int(time.time() * 1000),
        "control": {
            "available": bool(health.get("runtime_available", True)),
            "source": health.get("source", "control_plane"),
            "diagnostic": not bool(health.get("runtime_available", True)),
        },
        "health": health,
        "enforcement": enforcement,
        "operator": project_operator_state(health, enforcement),
        "metrics": metrics,
        "queue": queue,
        # WEB-002 kernel view: sensor counters only, derived from the queue
        # doc above, so the 3s snapshot/SSE path gains no control cost. The
        # kernel record pages are a separate 60s-cached endpoint.
        "kernel": {"sensors": _kernel_sensors(queue)},
        # XDR-CORR-003: the correlation plane is a first-class operator view.
        # xdr.list is a read-only document of advisory evidence joins over
        # in-memory counters, so it costs the snapshot nothing extra.
        "xdr": _read("xdr.list"),
        "incident_counters": incident_counters,
        "forensic": forensic,
        "feed": {"available": feed["available"], "path": feed["path"], "total_scanned": feed["total_scanned"]},
        # ALERT-FILE-001: additive local-only view; the authoritative count is
        # metrics.alert_file.written (process lifetime), never this tail.
        "alerts": alerts,
        # FP-FEEDBACK-001: operator marks from a local advisory file. Never
        # feeds detection, policy, correlation or enforcement.
        "fp_feedback": {
            "count": fp_feedback.count(),
            "source": "local_log",
            "advisory": True,
        },
        # REL-GATE-VIEW-001: read-only gate board projection so the operator
        # can watch release readiness and the 24h soak from one page. Never
        # an enforcement or shippability claim of its own — the release
        # status file stays the single authority.
        "release": _read_release_gates(),
        "incidents": incidents,
        "threat": _threat_posture(incidents, health),
        "rules_runtime": {
            "active": int(health.get("rules_loaded", 0) or 0),
            "policies_active": int(health.get("policies_loaded", 0) or 0),
            "catalog": len(rules.get("nids_rules", [])) if isinstance(rules, dict) else 0,
            "source": "control_daemon_health",
        },
        "rules": rules.get("nids_rules", []) if isinstance(rules, dict) else [],
        # EVT-162: the five components as concepts (fast path: health-derived
        # + path checks, so the cached snapshot stays cheap; deep probes live
        # in `aegisctl components`). Built inside the snapshot, so the test
        # hook _reset_snapshot_cache covers it with no new hook.
        "components": components_status(health),
    }


# Short-TTL cache: snapshot() costs ~5-7s (forensics.verify alone is ~4.5s),
# and the page polls every 3s. Without a cache every client tick re-verified
# the whole forensic ring and competed with the launcher's readiness probe
# on the single control pipe. TTL 5s (>= the 3s poll) serves most polls from
# cache; the stamp is the COMPLETION time -- stamping the start time made a
# 5s build always exceed the TTL, so the cache never hit.
_SNAPSHOT_TTL_S = 5.0
_snapshot_cache: dict[str, Any] = {"at": 0.0, "doc": None}
# F-09: Flask runs threaded=True; without a lock concurrent polls each ran a
# full snapshot build (thundering herd on the single control pipe). The lock
# makes the build single-flight: waiters re-check the TTL after acquiring.
_SNAPSHOT_LOCK = threading.Lock()

# forensics.verify is the snapshot's dominant cost (~4.5s: a full ring
# hash-chain check). It is slow-moving integrity data -- re-verifying on
# every 3-5s dashboard tick put the single control pipe at ~100% duty the
# moment any display was up (health reads and the launcher probe starved).
# Cached 60s: periodic snapshots cost ~0.4s and the page still shows a
# recent verification. On-demand full verify remains available on the CLI.
_FORENSIC_TTL_S = 60.0
_forensic_cache: dict[str, Any] = {"at": 0.0, "doc": None}


def _read_forensic_cached() -> Any:
    now = time.time()
    fc = _forensic_cache
    if fc["doc"] is not None and now - fc["at"] < _FORENSIC_TTL_S:
        return fc["doc"]
    # Never cache a read failure: a transient pipe hiccup must not pin a
    # stale "verified" answer for a minute.
    doc = _read("forensics.verify")
    if doc is None:
        return None
    fc["at"] = time.time()
    fc["doc"] = doc
    return doc


# WEB-002 kernel sensor view. The sensors block derives from the queue.stats
# doc the snapshot already fetches, so it costs zero extra control calls. The
# record pages are two forensics.list calls (canonical source 1 = wfp_sensor,
# 14 = file_sensor); each costs ~4s (~retained-window scan + hash-chain
# verify), which is why they ride their own 60s cache and a separate
# endpoint -- never the 3s snapshot/SSE loop.
#
# Page sizing: 256KB is the daemon's own per-page ceiling (advertised in
# max_bytes and clamped at FORENSIC_PAGE_MAX_BYTES); at ~330B/entry that is
# ~770 records. The wfp page typically covers the complete retained window
# (truncated=false) at lab rates, so the newest kernel records are included;
# minifilter volume is orders of magnitude higher, so its page truncates at
# the ceiling and the view labels that instead of pretending otherwise.
_KERNEL_FEED_TTL_S = 60.0
_KERNEL_FEED_LIMIT = 800
_KERNEL_FEED_MAX_BYTES = 256 * 1024
_KERNEL_SOURCES = (("wfp", 1), ("file", 14))
_kernel_feed_cache: dict[str, Any] = {"at": 0.0, "doc": None}


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _kernel_sensors(queue: Any) -> dict[str, Any]:
    """Kernel-sensor counters extracted from a queue.stats document.

    Passes the daemon's own blocks through unmodified (wfp callout,
    minifilter) plus the kernel ingress producers' pushed/dropped counters.
    No record content and no inference -- the view never invents state.
    """
    q = queue if isinstance(queue, dict) else {}
    wfp = q.get("wfp") if isinstance(q.get("wfp"), dict) else None
    minifilter = q.get("minifilter") if isinstance(q.get("minifilter"), dict) else None
    by_source = q.get("by_source") if isinstance(q.get("by_source"), list) else []
    ingress = [
        {
            "name": item.get("name"),
            "pushed": _as_int(item.get("pushed")),
            "dropped": _as_int(item.get("dropped")),
        }
        for item in by_source
        if isinstance(item, dict) and item.get("name") in ("capture_wfp", "capture_fim")
    ]
    return {
        "available": bool(wfp or minifilter or ingress),
        "wfp": wfp,
        "minifilter": minifilter,
        "ingress": ingress,
        "depth": q.get("depth"),
        "pushed_total": q.get("pushed_total"),
        "dropped_total": q.get("dropped_total"),
        "shed_overload": q.get("shed_overload"),
    }


def _kernel_feed_doc(doc: Any) -> dict[str, Any]:
    """Normalize one forensics.list page; never invent records."""
    if not isinstance(doc, dict) or not doc:
        return {
            "available": False,
            "records": [],
            "records_matched": 0,
            "records_returned": 0,
            "ring_records": 0,
            "oldest_record_seq": None,
            "truncated": False,
            "verified": False,
            "integrity": "unavailable",
        }
    records = doc.get("records")
    return {
        "available": bool(doc.get("available", True)),
        "records": records if isinstance(records, list) else [],
        "records_matched": _as_int(doc.get("records_matched")),
        "records_returned": _as_int(doc.get("records_returned")),
        "ring_records": _as_int(doc.get("ring_records")),
        "oldest_record_seq": doc.get("oldest_record_seq"),
        "truncated": bool(doc.get("truncated")),
        "verified": bool(doc.get("verified")),
        "integrity": str(doc.get("integrity", "unknown")),
    }


def _read_kernel_feeds_cached() -> dict[str, Any]:
    """One forensics.list page per kernel source, cached 60s.

    Each page scans the retained forensic window and verifies its hash
    chain (~4s), so this must stay off the snapshot path: the 3s dashboard
    tick never waits on it. Cached pages carry their fetch time so the view
    can label freshness; a failed read is never cached.
    """
    now = time.time()
    kc = _kernel_feed_cache
    if kc["doc"] is not None and now - kc["at"] < _KERNEL_FEED_TTL_S:
        return kc["doc"]
    feeds: dict[str, Any] = {}
    answered = False
    for key, source in _KERNEL_SOURCES:
        page = _read(
            "forensics.list",
            {
                "source": source,
                "limit": _KERNEL_FEED_LIMIT,
                "max_bytes": _KERNEL_FEED_MAX_BYTES,
            },
        )
        if page:
            answered = True
        feeds[key] = _kernel_feed_doc(page)
    doc = {"fetched_at_ms": int(time.time() * 1000), "feeds": feeds}
    if answered:  # a transient pipe hiccup must not pin an empty answer
        kc["at"] = time.time()
        kc["doc"] = doc
    return doc


def _kernel_payload() -> dict[str, Any]:
    """Complete kernel view: live counters + cached record pages.

    Composed here rather than inside snapshot(): the counters ride the
    snapshot (cheap), the pages ride /api/kernel (heavy, 60s cached).
    """
    return {
        "schema": "aegis.kernel.v1",
        "timestamp_ms": int(time.time() * 1000),
        "sensors": _kernel_sensors(_read("queue.stats")),
        **_read_kernel_feeds_cached(),
    }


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


INDEX_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS NIDS — Operator Console</title>
<style>
:root{--bg:#070b10;--bg2:#0a1017;--panel:#0f1821;--panel2:#0b131a;--line:#1c2833;--line2:#263543;--text:#e7eef5;--muted:#8ba0af;--ok:#4ade80;--warn:#f5c451;--bad:#f87171;--crit:#fb7185;--high:#fb9c4a;--med:#f7d34a;--low:#93a6b3;--info:#5ea9f7;--accent:#38bdf8;--shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px -18px rgba(0,0,0,.9)}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{font-family:'Inter',system-ui,'Segoe UI',sans-serif;background:radial-gradient(1200px 600px at 20% -10%,#0d1a24 0%,var(--bg) 60%);color:var(--text);margin:0;padding:0;font-size:13.5px;-webkit-font-smoothing:antialiased}
header{position:sticky;top:0;z-index:20;background:rgba(7,11,16,.93);backdrop-filter:blur(10px);border-bottom:1px solid var(--line);padding:10px 24px;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px}
.brand .mark{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;font-weight:800;font-size:14px;color:#04121a;background:linear-gradient(135deg,var(--accent),#4ade80);box-shadow:0 0 0 1px rgba(56,189,248,.25)}
header h1{font-size:14.5px;margin:0;letter-spacing:.6px;font-weight:700}
header .sub{color:var(--muted);font-size:11.5px;letter-spacing:.2px}
.hdr-stats{display:flex;align-items:center;gap:8px}
.hdr-stats .live{display:flex;align-items:center;gap:6px;color:var(--muted);font-size:11.5px;font-variant-numeric:tabular-nums}
nav{margin-left:auto;display:flex;gap:2px;flex-wrap:wrap}
nav a{color:var(--muted);text-decoration:none;font-size:12.5px;padding:6px 11px;border-radius:7px;border:1px solid transparent}
nav a:hover{background:#131f29;color:var(--text);border-color:var(--line)}
nav a.active{background:rgba(56,189,248,.10);color:#bfe7ff;border-color:rgba(56,189,248,.35)}
.wrap{max-width:1520px;margin:0 auto;padding:18px 24px 64px}
.banner{display:none;border:1px solid var(--warn);background:rgba(255,200,87,.08);color:var(--warn);border-radius:8px;padding:10px 14px;margin:12px 0;font-size:13px}
.banner.off{display:block}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(205px,1fr));gap:10px;margin:12px 0}
.card{background:linear-gradient(180deg,var(--panel) 0%,var(--panel2) 100%);border:1px solid var(--line);border-radius:10px;padding:12px 14px;box-shadow:var(--shadow)}
.card .k{color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.9px;font-weight:600}
.card .v{font-size:21px;font-weight:700;margin-top:6px;letter-spacing:-.3px;line-height:1.15;font-variant-numeric:tabular-nums}
.card .s{color:var(--muted);font-size:11.5px;margin-top:5px;line-height:1.4}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,'Cascadia Mono',monospace;font-size:12px;font-variant-numeric:tabular-nums}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.crit{color:var(--crit)}
.muted{color:var(--muted)}.small{font-size:12px}
.panel{background:linear-gradient(180deg,var(--panel) 0%,var(--panel2) 100%);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:16px 0;box-shadow:var(--shadow);scroll-margin-top:76px}
.panel h2{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap;font-size:11.5px;text-transform:uppercase;letter-spacing:1.1px;color:#a9becb;margin:0 0 12px;padding-bottom:10px;border-bottom:1px solid var(--line);font-weight:700}
.grid2{display:grid;grid-template-columns:minmax(0,1.9fr) minmax(280px,1fr);gap:14px}
@media(max-width:980px){.grid2{grid-template-columns:1fr}}
.tbl-wrap{max-height:420px;overflow:auto;border:1px solid var(--line);border-radius:9px;background:var(--bg2)}
table{width:100%;border-collapse:collapse;font-size:12.8px}
td,th{padding:8px 11px;border-bottom:1px solid #16222c;text-align:left;vertical-align:top}
thead th{position:sticky;top:0;z-index:1;background:#101a24;color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.7px;font-weight:700}
tbody tr:nth-child(even){background:rgba(255,255,255,.014)}
tbody tr:hover{background:rgba(56,189,248,.05)}
tr:last-child td{border-bottom:none}
.pill{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11.5px;font-weight:700;letter-spacing:.3px}
.pill.ok{background:rgba(96,211,148,.14)}.pill.warn{background:rgba(255,200,87,.14)}.pill.bad{background:rgba(255,107,107,.16)}.pill.crit{background:rgba(255,85,85,.18)}.pill.info{background:rgba(110,168,254,.14)}.pill.mut{background:#1c2a34;color:var(--muted)}
.chip{display:inline-block;min-width:64px;text-align:center;padding:2px 8px;border-radius:5px;font-size:11px;font-weight:700}
.sev-critical{background:rgba(255,85,85,.18);color:var(--crit)}
.sev-high{background:rgba(255,166,77,.16);color:var(--high)}
.sev-medium{background:rgba(255,217,61,.13);color:var(--med)}
.sev-low,.sev-info,.sev-unknown{background:#1c2a34;color:var(--low)}
.st-PEP_UNVERIFIED{background:rgba(255,200,87,.15);color:var(--warn)}
.st-BLOCKED_CONFIRMED,.st-QUARANTINED_CONFIRMED{background:rgba(96,211,148,.18);color:var(--ok)}
.st-ENFORCED,.st-DETECTED,.st-OBSERVED,.st-ALERTED{background:#1c2a34;color:var(--text)}
.controls{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.controls input[type=search]{flex:1;min-width:180px;background:#0d151c;border:1px solid var(--line);border-radius:7px;color:var(--text);padding:7px 10px;font-size:13px}
.controls select{background:#0d151c;border:1px solid var(--line);border-radius:7px;color:var(--text);padding:6px 8px;font-size:12.5px}
.controls label{font-size:12px;color:var(--muted);display:flex;gap:6px;align-items:center}
.controls button{background:#1b2831;border:1px solid var(--line);border-radius:7px;color:var(--text);padding:6px 12px;font-size:12.5px;cursor:pointer}
.controls button:hover{background:#23343f}
.controls button.primary{border-color:var(--ok);color:var(--ok)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:1px}
.dot.on{background:var(--ok)}.dot.retry{background:var(--warn);animation:blink 1s infinite}.dot.off{background:var(--bad)}
@keyframes blink{50%{opacity:.35}}
.defcon-strip{display:flex;gap:4px;margin-top:8px}
.defcon-strip div{flex:1;height:6px;border-radius:3px;background:#1c2a34}
.receipt-note{font-size:11.5px;color:var(--muted);margin-top:8px}
.subrow{display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-bottom:1px solid #1d2c36;font-size:13px}
.subrow:last-child{border-bottom:none}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:6px 18px;font-size:13px}
.kv div span:first-child{color:var(--muted)}
.feed-empty{color:var(--muted);font-size:13px;padding:14px 4px}
details summary{cursor:pointer;color:var(--muted);font-size:12px;margin-top:6px}
.h3{font-size:11px;text-transform:uppercase;letter-spacing:.9px;color:var(--muted);margin:16px 0 8px;font-weight:700}
.editor{border:1px solid var(--line);border-radius:9px;padding:12px 14px;background:var(--bg2);margin:0 0 12px}
.editor-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px 12px}
.editor label{display:flex;flex-direction:column;gap:4px;font-size:10px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);font-weight:700}
.editor label.wide{margin-top:8px}
.editor input,.editor select{background:#0b131a;border:1px solid var(--line);border-radius:6px;color:var(--text);padding:7px 9px;font-size:12.5px;font-family:inherit}
.editor input:focus,.editor select:focus,.controls input:focus,.controls select:focus{outline:none;border-color:rgba(56,189,248,.55);box-shadow:0 0 0 2px rgba(56,189,248,.12)}
.controls button.danger{border-color:rgba(248,113,113,.45);color:#fca5a5}
.controls button:disabled{opacity:.4;cursor:not-allowed}
tr.rule-row{cursor:pointer}
tr.rule-row.sel{background:rgba(56,189,248,.10) !important;box-shadow:inset 2px 0 0 var(--accent)}
.sep{height:1px;background:var(--line);margin:16px 0}
.pill{white-space:nowrap}
.pill.lg{font-size:12px;padding:3px 11px}
code{font-family:ui-monospace,Consolas,monospace;font-size:11.5px;background:#0c141b;border:1px solid var(--line);border-radius:4px;padding:0 4px;color:#b9d7e6}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-track{background:var(--bg2)}
::-webkit-scrollbar-thumb{background:#22323f;border-radius:6px}
::-webkit-scrollbar-thumb:hover{background:#2f4557}
footer{color:var(--muted);font-size:11.5px;text-align:center;margin-top:28px;padding-top:16px;border-top:1px solid var(--line)}
</style></head><body>
<header>
  <div class="brand">
    <div class="mark">A</div>
    <div>
      <h1>AEGIS NIDS</h1>
      <div class="sub">Windows operator console · read views with role-gated admin actions</div>
    </div>
  </div>
  <div class="hdr-stats">
    <span id="hdrState" class="pill mut lg">connecting…</span>
    <span id="hdrMode" class="pill mut lg">—</span>
    <span id="hdrRole" class="pill mut lg">session</span>
    <span class="live"><span class="dot on" id="liveDot"></span><span id="hdrUpdated">connecting…</span></span>
  </div>
  <nav id="nav">
    <a href="#overview">Overview</a><a href="#sensor">Sensor</a><a href="#detection">Detection</a>
    <a href="#correlation">Correlation</a><a href="#release">Release</a><a href="#alerts">Alerts</a><a href="#kernel">Kernel</a>
    <a href="#rules">Rules</a><a href="#enforcement">Enforcement</a>
    <a href="#evidence">Forensics</a><a href="#integrity">Integrity</a><a href="#operations">Operations</a><a href="#system">System</a>
  </nav>
</header>
<div class="wrap">
  <div id="banner" class="banner"></div>

  <div id="overview"></div>

  <div id="sensor" class="panel">
    <h2>Packet Sensor <span class="muted small" id="sensorBound">bound: —</span><span class="pill mut" style="margin-left:auto">privileged action</span></h2>
    <div class="controls">
      <select id="sensorPick"></select>
      <button id="sensorBind" class="primary">Bind</button>
      <button id="sensorAuto">Auto</button>
      <span class="small muted" id="sensorNote">Rebinding changes acquisition only — the service keeps running and no host effect is involved. Needs an elevated operator session.</span>
    </div>
  </div>

  <div id="detection" class="panel">
    <h2>Detection Feed <span class="muted small" id="feedMeta"></span></h2>
    <div class="controls">
      <input type="search" id="q" placeholder="Filter by rule, IP, event text…">
      <select id="sevFilter">
        <option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option>
      </select>
      <select id="stFilter">
        <option value="">All statuses</option><option>DETECTED</option><option>OBSERVED</option><option>ALERTED</option>
        <option>PEP_UNVERIFIED</option><option>BLOCKED_CONFIRMED</option><option>QUARANTINED_CONFIRMED</option>
      </select>
      <label><input type="checkbox" id="confirmedOnly"> confirmed only</label>
      <span class="small muted" id="feedCount"></span>
    </div>
    <div id="feedTable"></div>
  </div>

  <div id="correlation" class="panel">
    <h2>Correlation Plane (XDR) <span class="muted small" id="xdrMeta"></span></h2>
    <div id="xdrCards" class="cards"></div>
    <div class="h3">Correlated incidents</div>
    <div id="xdrTable"></div>
    <div class="receipt-note">Advisory evidence correlation: host and network observations of the same entity are joined into one incident. Read-only, never a host action and never an enforcement claim.</div>
  </div>

  <div id="release" class="panel">
    <h2>Release Gates <span class="muted small" id="releaseMeta"></span></h2>
    <div id="releaseCards" class="cards"></div>
    <div class="h3">24h soak progress</div>
    <div id="soakBox"></div>
    <div class="receipt-note">Read-only projection of <code>release/release-status.json</code> (the single gate authority) and the newest <code>admin-evidence/e5-soak-*/check-*.json</code> written by the owner's monitor. The dashboard never writes these files and never touches the running services.</div>
  </div>

  <div id="alerts" class="panel">
    <h2>Local Alerts <span class="muted small" id="alertMeta"></span></h2>
    <div class="receipt-note">Local file only (<code>D:\\AEGIS\\logs\\alerts.ndjson</code>). No egress, no transport, no secrets. The count is process-lifetime successful appends from the daemon, not a bounded tail. Advisory: an alert is a detection label, never a host-effect claim.</div>
    <div id="alertTable"></div>
  </div>

  <div id="kernel" class="panel">
    <h2>Kernel Sensors <span class="muted small" id="kernelMeta"></span></h2>
    <div id="kernelSensors"></div>
    <div id="kernelFeeds"></div>
    <div class="h3">Event queue by source</div>
    <div id="queueTable"></div>
    <div class="receipt-note">Observe-only: the WFP payload callout (AegisWfp) and the minifilter copy what the kernel delivered — counters come from the daemon, records are ring-attested (CRC + hash chain, verified per record). Payload text stays in the ring; this view shows lengths, never bytes.</div>
  </div>

  <div class="grid2">
    <div class="panel" id="rules">
      <h2>Detection Rules <span class="muted small" id="ruleCount"></span></h2>
      <div class="controls"><input type="search" id="ruleQ" placeholder="Filter rules…"></div>
      <div class="editor" id="ruleEditor">
        <div class="editor-grid">
          <label>Rule ID<input id="fRuleId" placeholder="R9001" autocomplete="off"></label>
          <label>Name<input id="fName" autocomplete="off"></label>
          <label>Category<input id="fCategory" placeholder="Injection" autocomplete="off"></label>
          <label>Layer<input id="fLayer" placeholder="L7" autocomplete="off"></label>
          <label>Severity<select id="fSeverity"></select></label>
          <label>Action<select id="fAction"></select></label>
        </div>
        <label class="wide">match_pattern — Zig authoritative (fast, literal)
          <input id="fMatch" autocomplete="off"></label>
        <label class="wide">regex_pattern — Tier-2 advisory (never authoritative)
          <input id="fRegex" autocomplete="off"></label>
        <div class="controls" style="margin-top:10px">
          <button id="ruleSave" class="primary">Save rule</button>
          <button id="ruleNew">New</button>
          <button id="ruleDelete" class="danger">Delete</button>
          <button id="ruleReload">Reload daemon</button>
          <span class="small muted" id="ruleNote">Pick a row to edit, or New. Writes go through <code>aegisctl rules add/update/delete</code> and then a reload.</span>
        </div>
      </div>
      <div id="ruleTable"></div>
    </div>
    <div>
      <div class="panel" id="enforcement">
        <h2>Policy &amp; Host-Effect Status</h2>
        <div id="enfBody" class="kv"></div>
        <div class="receipt-note">Confirmed blocks and quarantines require a validated EnforcementReceipt (status ENFORCED + host-effect proof + provider read-back). Log lines and policy labels alone never count.</div>
      </div>
      <div class="panel" id="system">
        <h2>Runtime &amp; Subsystems</h2>
        <div id="sysBody"></div>
        <h2 style="margin-top:14px">AEGIS Components</h2>
        <div id="compBody"></div>
        <h2 style="margin-top:14px">Workers &amp; Data Plane</h2>
        <div id="workerBody" class="kv"></div>
        <h2 style="margin-top:14px">Forensic Integrity</h2>
        <div id="forensicBody" class="kv"></div>
      </div>
    </div>
  </div>
  <div id="evidence" class="panel">
    <h2>Forensics &amp; Policy <span class="muted small" id="evidenceMeta"></span></h2>
    <div id="evidenceBody" class="kv"></div>
    <div class="row" style="margin-top:8px">
      <button class="btn" id="policyReload" type="button" disabled>Reload policy set</button>
      <span class="muted small" id="policyReloadNote">policy reload is an administrator action</span>
    </div>
    <div class="receipt-note">Verdicts come from <code>aegisctl forensics verify</code>, <code>policy validate</code> and <code>policy verify</code>. A policy set that reports <code>SIDECAR_ABSENT</code> is unsigned: the anchor is operator-owned trust material and cannot be generated here.</div>
  </div>

  <div id="integrity" class="panel">
    <h2>Integrity &amp; Channels <span class="muted small" id="integrityMeta"></span></h2>
    <div id="integrityBody" class="kv"></div>
    <div class="receipt-note">Readiness is the production gate verdict taken from <code>aegisctl readiness</code>; the authority invariant is the one-authority check; the bridge row is the brain channel's own diagnostic. Probed on a 30s cache so the page stays responsive.</div>
  </div>

  <div id="operations" class="panel">
    <h2>Operations <span class="muted small" id="opsMeta"></span></h2>
    <div id="opsSession" class="receipt-note" style="margin:0 0 12px"></div>
    <div id="opsGroups"></div>
    <div class="receipt-note">Every row below is a real <code>aegisctl</code> command — the console only projects it. PRIVILEGED rows need an elevated session and stay audited by the daemon.</div>
  </div>

  <footer>AEGIS operator console — admin actions are role-gated by the control plane. Rust PEP records detection evidence only; host effects are unavailable.</footer>
</div>
<script>
const $=id=>document.getElementById(id);
function esc(x){return String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function num(x){const n=Number(x??0);return Number.isFinite(n)?n.toLocaleString():'0'}
function fmtTime(ms){if(!ms)return '—';const d=new Date(ms);const p=n=>String(n).padStart(2,'0');
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds())}
function relTime(ms){if(!ms)return '—';const s=Math.max(0,(Date.now()-ms)/1000);
  if(s<60)return Math.floor(s)+'s ago';if(s<3600)return Math.floor(s/60)+'m '+Math.floor(s%60)+'s ago';
  if(s<86400)return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m ago';return Math.floor(s/86400)+'d ago'}
function uptime(ms){ms=Number(ms??0);if(!ms)return '—';const s=Math.floor(ms/1000);
  if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m '+(s%60)+'s';return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m'}
function sevClass(s){return 'sev-'+String(s??'').toLowerCase()}
function sevLabel(s){return String(s??'UNKNOWN').toUpperCase()}

let snap=null,lastOk=0,fails=0,mode='connecting';
const REFRESH_MS=3000;

function statePill(state,degraded){
  const cls=(state==='RUNNING'||state==='READY')&&!degraded?'ok':(state==='FAILED'?'bad':'warn');
  return `<span class="pill ${cls}">${esc(state||'UNKNOWN')}</span>`}

function renderHeader(){
  const o=snap.operator||{},h=snap.health||{},c=snap.control||{};
  $('hdrState').innerHTML=statePill(h.state,h.degraded);
  $('hdrState').title='runtime state: '+(h.state||'unknown')+(c.diagnostic?' (diagnostic, daemon unavailable)':'');
  const gate=o.prevention_gate==='open'?'open':'closed';
  $('hdrMode').className='pill '+(o.enforcement_label==='OBSERVE_ONLY'?'mut':(o.host_effect_capable?'ok':'warn'));
  $('hdrMode').textContent=o.enforcement_label||'—';
  $('hdrMode').title='prevention gate: '+gate+'; host-effect capable: '+(o.host_effect_capable?'yes':'no');
  $('hdrUpdated').textContent=lastOk?'live · updated '+relTime(lastOk):(fails?'fetch failing':'connecting…');
  const dot=$('liveDot');
  if(dot)dot.className='dot '+(mode==='online'?'on':(mode==='retrying'?'retry':'off'));
}

function renderBanner(){
  const b=$('banner');let msg='';
  const c=snap.control||{};
  if(!c.available)msg='Control plane unavailable — subsystem data below is diagnostic only (PID/process inspection). Start the AEGIS runtime for authoritative state.';
  else if(snap.forensic&&snap.forensic.integrity==='failed')msg='Forensic integrity check FAILED — hash chain verification failed. Treat forensic records as suspect.';
  else if(snap.feed&&snap.feed.available===false)msg='No evidence log yet (logs/aegis_core.ndjson absent). Detection feed will populate once the runtime writes canonical events.';
  // OPERATOR-001: per-threat banner from the SAME read-only snapshot the rest
  // of the page uses. DEFCON 5 (SAFE) shows nothing; no new control call and
  // no enforcement claim — the daemon counter remains the authority.
  else if(snap.threat&&Number(snap.threat.defcon||5)<=3){
    const th=snap.threat;
    msg='Threat posture '+(th.label||'HIGH')+' (DEFCON '+th.defcon+') — '+(th.critical||0)+' critical, '+(th.high||0)+' high detections recorded. Detection-only; no enforcement implied.';
  }
  b.textContent=msg;b.classList.toggle('off',!!msg);
}

// kpi contract: label and sub are plain text (escaped here); value is
// trusted HTML by convention (statePill() output or esc()/num()-built
// strings at every call site) and must never carry raw daemon strings.
function kpi(label,value,cls,sub){return `<div class="card"><div class="k">${esc(label)}</div><div class="v ${cls||''}">${value}</div>${sub?`<div class="s">${esc(sub)}</div>`:''}</div>`}

function renderOverview(){
  const h=snap.health||{},m=snap.metrics||{},ic=snap.incident_counters||{},f=snap.forensic||{},t=snap.threat||{},o=snap.operator||{};
  const events=Number(m.events_processed??h.counters?.out_events??0);
  const errors=Number(m.errors??h.counters?.errors??0);
  const det=Number(m.detections??ic.detections??0);
  const open=Number(ic.incidents_open??m.incidents_open??0);
  const fState=f.integrity==='ok'?'ok':(f.integrity==='failed'?'bad':(f.integrity?'bad':'warn'));
  const fText=f.integrity?f.integrity.toUpperCase():(f.verified===false?'UNAVAILABLE':'NO DATA');
  let out='<div class="cards">';
  out+=kpi('Runtime',statePill(h.state,h.degraded),'','uptime '+uptime(h.uptime_ms)+', v'+esc(h.version||'?'));
  const li=t.ladder_inputs||{};
  const sev=(li.critical!==undefined)?`${num(li.critical)}/${num(li.high)}/${num(li.medium)} crit/high/med detections`
    :`${num(t.critical)}/${num(t.high)}/${num(t.medium)} crit/high/med in feed`;
  out+=kpi('Threat Posture',`DEFCON ${t.defcon||5} · ${esc(t.label||'—')}`,t.defcon<=2?'crit':(t.defcon===3?'warn':'ok'),
    `${sev} · ${num(t.confirmed_effects)} confirmed effects · severity-weighted, not event volume`);
  out+=kpi('Enforcement Mode',esc(o.enforcement_label||'—'),o.enforcement_label==='ENFORCEMENT_READY'?'ok':(o.enforcement_label==='OBSERVE_ONLY'?'warn':'bad'),
    'gate '+(o.prevention_gate||'closed')+(o.host_effect_capable?' · host-effect capable':' · no host effect'));
  out+=kpi('Events',num(events),'ok',errors?`${num(errors)} errors`:'no errors');
  out+=kpi('Detections',num(det),det?'warn':'',open?`${num(open)} open`:'');
  out+=kpi('Rules',num(snap.rules?.length??0),'ok','from configs/Rules.json');
  out+=kpi('Forensic Integrity',esc(fText),fState,`records ${num(f.records)}`);
  out+=kpi('Control Plane',snap.control?.available?'LIVE':'DIAGNOSTIC',snap.control?.available?'ok':'warn',
    snap.control?.available?'authoritative daemon data':'subsystem data is diagnostic only');
  // RESOURCE-TELEMETRY-001: sampled gauges. A missing/null CPU is shown as —,
  // never 0 (which would fabricate a measurement). 1 core = 100% by definition.
  const r=h.resources||{};
  const cpu=(r.cpu_percent===null||r.cpu_percent===undefined)?'—':Number(r.cpu_percent).toFixed(1)+'%';
  const cpuCls=(r.cpu_percent===null||r.cpu_percent===undefined)?'':(r.cpu_percent>=80?'bad':(r.cpu_percent>=50?'warn':'ok'));
  const cpuSub=r.seeded?'sampled · 1 core = 100%':'no previous sample';
  out+=kpi('CPU (process)',cpu,cpuCls,cpuSub);
  const ws=(r.working_set_bytes===undefined||r.working_set_bytes===null)?'—':(Number(r.working_set_bytes)/1048576).toFixed(0)+' MB';
  const pv=(r.private_bytes===undefined||r.private_bytes===null)?'—':(Number(r.private_bytes)/1048576).toFixed(0)+' MB';
  out+=kpi('Memory (process)',ws,'',r.available?('private '+pv+' · sampled '+relTime(r.sampled_at_ms)):'unavailable');
  // FP-FEEDBACK-001: advisory operator marks from a local file. Never a
  // detection counter and never a suppression signal.
  const fp=snap.fp_feedback||{};
  out+=kpi('FP marks (advisory)',(fp.count===undefined?'—':num(fp.count)),'',
    'operator feedback, local log · no detection effect');
  out+='</div>';
  const strip=Array.from({length:5},(_,i)=>{const lvl=i+1;const active=lvl>=(t.defcon||5);
    const col=[ '','var(--crit)','var(--high)','var(--med)','var(--low)','var(--ok)'][t.defcon||5];
    return `<div style="${active&&col?`background:${col}`:''}"></div>`}).join('');
  out+=`<div class="defcon-strip" title="DEFCON ${t.defcon||5} — derived from evidence, not an enforcement claim">${strip}</div>
  <div class="small muted" style="margin-top:4px">DEFCON ${t.defcon||5} is derived from local evidence records (${t.basis?esc(t.basis):''}).</div>`;
  $('overview').innerHTML=out;
}

function feedRows(){
  const q=$('q').value.trim().toLowerCase();
  const sev=$('sevFilter').value;const st=$('stFilter').value;const confOnly=$('confirmedOnly').checked;
  return (snap.incidents||[]).filter(i=>{
    if(confOnly&&!i.receipt_valid)return false;
    if(sev&&String(i.severity??'').toLowerCase()!==sev)return false;
    if(st&&i.status!==st)return false;
    if(q){const hay=[i.rule_id,i.src_ip,i.dst_ip,i.status,i.evidence,i.incident_id].join(' ').toLowerCase();if(!hay.includes(q))return false}
    return true});
}

// REL-GATE-VIEW-001: feed rows resolve raw rule hashes back to catalog
// names client-side, same mapping the kernel tables already use.
function feedRuleCell(id,byHash){
  const s=String(id||'');const n=Number(id||0);
  if(!n)return s?'<span class="pill info">'+esc(s)+'</span>':'<span class="muted">—</span>';
  const r=byHash.get(n>>>0);
  return r?`<span class="pill info" title="rule hash ${n}">${esc(r.rule_id)}</span> <span class="small muted">${esc(r.name||'')}</span>`
          :`<span class="muted small" title="rule hash with no catalog match">#${esc(String(n))}</span>`;
}
function renderFeed(){
  const rows=feedRows();
  const byHash=ruleNameByHash();
  $('feedCount').textContent=`${rows.length} shown`;
  const f=snap.feed||{};
  $('feedMeta').textContent=f.available?`· source ${f.path} · ${f.total_scanned} records scanned`:'';
  if(!rows.length){$('feedTable').innerHTML=`<div class="feed-empty">${(snap.incidents||[]).length?'No records match the current filters.':'No detection records yet — the feed fills from logs/aegis_core.ndjson as the runtime processes events.'}</div>`;return}
  let html='<div class="tbl-wrap"><table><thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Source → Dest</th><th>Status</th><th>Detail</th></tr></thead><tbody>';
  for(const i of rows){
    const dst=i.dst_ip?esc(i.dst_ip):(i.detail&&i.detail.src_port?'port '+(i.detail.src_port??''):'—');
    const detail=[i.evidence?esc(i.evidence):null,i.receipt_valid?null:(i.receipt_errors&&i.receipt_errors.length?'receipt: '+esc(i.receipt_errors.join(', ')):null),
      i.detail&&i.detail.payload_len?'payload '+i.detail.payload_len+'B':null].filter(Boolean).join(' · ');
    html+=`<tr>
      <td class="small" title="${fmtTime(i.timestamp_ms)}">${fmtTime(i.timestamp_ms)}<div class="muted">${relTime(i.timestamp_ms)}</div></td>
      <td><span class="chip ${sevClass(i.severity)}">${sevLabel(i.severity)}</span></td>
      <td class="small">${feedRuleCell(i.rule_id,byHash)}</td>
      <td class="small">${esc(i.src_ip||'—')} → ${dst}</td>
      <td><span class="pill st-${esc(i.status)} ${i.receipt_valid?'ok':''}">${esc(i.status)}</span>${i.receipt_valid?'':(i.status==='PEP_UNVERIFIED'?' <span class="muted small">unverified</span>':'')}</td>
      <td class="small muted">${detail||'—'}</td></tr>`;
  }
  html+='</tbody></table></div>';$('feedTable').innerHTML=html;
}

function renderAlerts(){
  // ALERT-FILE-001: additive local-only view. Never claim enforcement from
  // an alert row; severity/action are advisory detection labels.
  const a=snap.alerts||{},m=(snap.metrics||{}).alert_file||{};
  // Older daemons have no alert_file counter: show —, never a fabricated 0.
  const written=(m.written===undefined||m.written===null)?'—':num(m.written);
  $('alertMeta').textContent=a.available?`· ${esc(a.path)} · ${a.total_scanned} scanned · ${written} written this process${m.failed?` · ${num(m.failed)} failed`:''}`:'· no local alert file yet';
  const rows=a.records||[];
  if(!rows.length){$('alertTable').innerHTML='<div class="feed-empty">No local alerts yet — this file fills from detections as the runtime runs.</div>';return}
  let html='<div class="tbl-wrap"><table><thead><tr><th>Time</th><th>Rule</th><th>Severity</th><th>Source → Dest</th><th>Status</th><th>Event</th></tr></thead><tbody>';
  for(const r of rows){
    const dst=r.dst_ip||(r.dst_port?('port '+r.dst_port):'—');
    html+=`<tr>
      <td class="small" title="${fmtTime(r.timestamp_ms)}">${fmtTime(r.timestamp_ms)}<div class="muted">${relTime(r.timestamp_ms)}</div></td>
      <td>${esc(r.rule_id??'—')}</td>
      <td><span class="chip ${sevClass(r.severity)}">${sevLabel(r.severity)}</span></td>
      <td class="small">${esc(r.src_ip||'—')} → ${esc(dst)}</td>
      <td><span class="pill st-${esc(r.status||'observed')}">${esc(r.status||'observed')}</span></td>
      <td class="small muted" title="Runtime ${esc(r.runtime_id||'legacy / unknown')}">#${esc(r.event_id??'—')}${r.action?' · '+esc(r.action):''}<div class="muted">${esc(r.runtime_id?r.runtime_id.slice(0,8):'legacy')}</div></td></tr>`;
  }
  html+='</tbody></table></div>';$('alertTable').innerHTML=html;
}

function renderRules(){
  const q=$('ruleQ').value.trim().toLowerCase();
  const rows=(snap.rules||[]).filter(r=>!q||[r.rule_id,r.name,r.category,r.severity,r.action].join(' ').toLowerCase().includes(q));
  const rt=snap.rules_runtime||{};
  $('ruleCount').textContent=`· ${rows.length} of ${(snap.rules||[]).length} shown · daemon active ${num(rt.active)} · policies ${num(rt.policies_active)} · catalog ${num(rt.catalog)}`;
  if(!rows.length){$('ruleTable').innerHTML='<div class="feed-empty">No rules loaded from configs/Rules.json.</div>';return}
  let html='<div class="tbl-wrap"><table><thead><tr><th>ID</th><th>Name</th><th>Category</th><th>Severity</th><th>Action</th><th>Layer</th></tr></thead><tbody>';
  for(const r of rows){
    html+=`<tr class="rule-row${String(r.rule_id)===editingRule?' sel':''}" data-rule="${esc(r.rule_id||'')}"><td class="mono">${esc(r.rule_id||'—')}</td><td>${esc(r.name||'—')}</td><td class="small muted">${esc(r.category||'—')}</td>
    <td><span class="chip ${sevClass(r.severity)}">${sevLabel(r.severity)}</span></td>
    <td class="small">${esc((r.action||'').toUpperCase())}</td><td class="small muted">${esc(r.layer||'—')}</td></tr>`;
  }
  html+='</tbody></table></div>';$('ruleTable').innerHTML=html;
  $('ruleTable').querySelectorAll('tr.rule-row').forEach(tr=>
    tr.addEventListener('click',()=>loadRule(tr.getAttribute('data-rule'))));
}

// --- rules editor (CAPABILITY-MAP-001) ------------------------------------
// The editor is a thin form over `aegisctl rules add|update|delete` plus a
// reload: validation, file write and the daemon swap stay in one place.
const SEVERITIES=['Low','Medium','High','Critical'];
const RULE_ACTIONS=['Pass','Log','Alert','RateLimit','Block','Drop','Quarantine','Escalate'];
let editingRule='',ruleMode='add';

function fillRuleChoices(){
  $('fSeverity').innerHTML=SEVERITIES.map(s=>`<option>${s}</option>`).join('');
  $('fAction').innerHTML=RULE_ACTIONS.map(a=>`<option>${a}</option>`).join('');
}
function loadRule(id){
  const r=((snap&&snap.rules)||[]).find(x=>String(x.rule_id)===String(id));
  if(!r)return;
  editingRule=String(r.rule_id);ruleMode='update';
  $('fRuleId').value=r.rule_id||'';$('fRuleId').readOnly=true;
  $('fName').value=r.name||'';$('fCategory').value=r.category||'';$('fLayer').value=r.layer||'';
  $('fSeverity').value=r.severity||'Medium';$('fAction').value=r.action||'Alert';
  $('fMatch').value=r.match_pattern||'';$('fRegex').value=r.regex_pattern||'';
  $('ruleNote').textContent='editing '+r.rule_id+' — Save writes it, Reload pushes it live.';
  if(snap)renderRules();
}
function newRule(){
  editingRule='';ruleMode='add';
  ['fRuleId','fName','fCategory','fLayer','fMatch','fRegex'].forEach(k=>$(k).value='');
  $('fRuleId').readOnly=false;$('fSeverity').value='Medium';$('fAction').value='Alert';
  $('ruleNote').textContent='new rule — a unique id, a name and at least one pattern are required.';
  if(snap)renderRules();
}
function ruleForm(){
  return {
    rule_id:$('fRuleId').value.trim(),
    name:$('fName').value.trim(),
    category:$('fCategory').value.trim(),
    layer:$('fLayer').value.trim(),
    severity:$('fSeverity').value,
    action:$('fAction').value,
    match_pattern:$('fMatch').value,
    regex_pattern:$('fRegex').value,
  };
}
async function ruleMutation(op){
  const rule=ruleForm();const id=rule.rule_id;
  const note=$('ruleNote');
  if(!id){note.textContent='rule id is required';return}
  if(op!=='delete'&&!rule.name){note.textContent='name is required';return}
  if(op!=='delete'&&!rule.match_pattern&&!rule.regex_pattern){note.textContent='a rule needs match_pattern or regex_pattern';return}
  const ask=op==='delete'?('Delete rule '+id+' from configs/Rules.json?'):(op==='add'?('Add rule '+id+'?'):('Update rule '+id+'?'));
  if(!window.confirm(ask)){note.textContent='cancelled';return}
  note.textContent=op+' '+id+'…';
  let res;
  try{
    const r=await fetch('/api/rules/mutate',{method:'POST',headers:{'Content-Type':'application/json','X-Aegis-Console':'1'},
      body:JSON.stringify({op,id,rule,confirm:true})});
    res=await r.json();
  }catch(e){note.textContent='request failed: '+e;return}
  if(res.partial){
    const rl=res.reload||{};
    note.textContent=op+' '+id+' written to config, but live reload failed (exit '+(rl.exit??'?')+') — '+(rl.stderr||rl.stdout||'').slice(0,160);
    editingRule='';ruleMode='add';refresh();
  }else if(res.ok&&res.result&&res.result.ok){
    const rl=res.reload||{};
    note.textContent=op+' '+id+' written · reload '+(rl.ok?'OK (exit '+rl.exit+')':'failed (exit '+(rl.exit??'?')+') — '+(rl.stderr||rl.stdout||'').slice(0,160));
    editingRule='';ruleMode='add';refresh();
  }else{
    const why=(res.message||(res.result&&(res.result.stderr||res.result.stdout))||res.error||'refused');
    note.textContent=op+' refused: '+String(why).slice(0,300)+(res.cli?(' · '+res.cli):'');
  }
}

let sessionDoc=null,capsDoc=null;
function applyRoleGates(){
  const admin=!!(sessionDoc&&sessionDoc.elevated);
  ['ruleSave','ruleNew','ruleDelete','ruleReload','sensorBind','sensorAuto'].forEach(id=>{
    const b=$(id);
    if(!b)return;
    b.disabled=!admin;
    b.title=admin?'':'Needs an elevated console session — the CLI equivalent is listed under Operations.';
  });
  const note=$('ruleNote');
  if(!admin&&note){
    note.innerHTML='Read-only session: rule writes and rebinds are locked. Launch the console from an administrator shell, or run the <code>aegisctl rules …</code> command shown under Operations.';
  }
}
function renderRole(){
  if(!sessionDoc)return;
  const el=$('hdrRole');if(!el)return;
  el.textContent=sessionDoc.role_label||'USER';
  el.className='pill lg '+(sessionDoc.elevated?'ok':'warn');
  el.title=sessionDoc.note||'';
}
async function refreshSession(){
  try{const r=await fetch('/api/session',{cache:'no-store'});
    if(r.ok){sessionDoc=await r.json();renderRole();applyRoleGates();renderOperations()}}catch(e){}
}
async function refreshCapabilities(){
  try{const r=await fetch('/api/capabilities',{cache:'no-store'});
    if(r.ok){capsDoc=await r.json();renderOperations()}}catch(e){}
}
function renderOperations(){
  if(!capsDoc)return;
  const s=capsDoc.session||{};
  $('opsMeta').textContent='· '+(s.role_label||'unknown')+' session · '+(capsDoc.groups||[]).reduce((a,g)=>a+(g.items||[]).length,0)+' capabilities';
  $('opsSession').innerHTML='<b>'+esc(s.role_label||'UNKNOWN')+'</b> · account <span class="mono">'+esc(s.account||'—')+'</span> · '+esc(s.note||'');
  let html='';
  for(const g of capsDoc.groups||[]){
    html+=`<div class="h3">${esc(g.name)}</div><div class="tbl-wrap"><table><thead><tr><th>Action</th><th>Role</th><th>Console surface</th><th>Command</th></tr></thead><tbody>`;
    for(const it of g.items){
      html+=`<tr><td><b>${esc(it.label)}</b><div class="small muted">${esc(it.detail||'')}</div></td>
        <td><span class="pill ${it.role==='privileged'?'warn':'ok'}">${it.role==='privileged'?'PRIVILEGED':'READ'}</span></td>
        <td class="small muted">${esc(it.panel||'shell only')}</td>
        <td class="mono">${esc(it.cli)}</td></tr>`;
    }
    html+='</tbody></table></div>';
  }
  $('opsGroups').innerHTML=html;
}

function kv(pairs){return pairs.map(([k,v,cls])=>`<div><span>${esc(k)}</span> <span class="${cls||''}">${v}</span></div>`).join('')}

function renderEnforcement(){
  const e=snap.enforcement||{},o=snap.operator||{},t=snap.threat||{};
  const cap=e.host_effect_capable;
  $('enfBody').innerHTML=kv([
    ['Prevention gate',`<span class="pill ${e.prevention_gate==='open'?'ok':'mut'}">${esc(e.prevention_gate||'closed').toUpperCase()}</span>`],
    ['Host effect capable',cap?'<span class="pill ok">YES</span>':'<span class="pill warn">NO</span>'],
    ['PEP available',e.pep_available?'<span class="pill ok">YES</span>':'<span class="pill warn">NO</span>'],
    ['WFP provider ready',e.provider_ready?'<span class="pill ok">READY</span>':'<span class="pill warn">UNAVAILABLE</span>'],
    ['Tier-3',esc(e.tier3||'—')+(e.tier3_enforcing?' <span class="pill ok">ENFORCING</span>':'')],
    ['Enforcement mode',esc(e.enforcement_mode||'detection-only')],
    ['Confirmed blocks (window)',num(t.confirmed_blocks),t.confirmed_blocks?'ok':''],
    ['Confirmed quarantines (window)',num(t.confirmed_quarantines),t.confirmed_quarantines?'ok':''],
    ['Receipt required',snap?esc(String(e.receipt_required)): 'yes'],
  ]);
}

function renderSystem(){
  const h=snap.health||{};
  const subs=h.subsystems||{};const names=Object.keys(subs);
  let html='<div>';
  for(const n of names.sort()){const s=subs[n];
    const run=s.state==='RUNNING'||s.state==='READY';
    html+=`<div class="subrow"><span>${esc(n)}</span><span>${statePill(s.state,false)} <span class="muted small">${s.pid?('pid '+s.pid):''}</span></span></div>`}
  if(!names.length)html+='<div class="feed-empty">No subsystem data (control plane unavailable).</div>';
  html+='</div>';
  $('sysBody').innerHTML=html;
  const w=h.workers||{};const req=['pipeline_ready','sensor_ready','nose_ready','etw_ready','fim_ready','registry_ready'];
  const ready=req.filter(k=>w[k]).length;
  const reasons=(w.failure_reasons||[]).join(', ');
  const dp=h.data_plane||{};
  const eo=h.exactly_once||{};
  const pep=h.rust_pep||h.rust_shield||{};
  $('workerBody').innerHTML=kv([
    ['Worker readiness',`${ready}/6 ${ready<6?'<span class="pill warn">PARTIAL</span>':'<span class="pill ok">READY</span>'}`],
    ['Failure reasons',esc(reasons||'none')||'none',reasons?'warn':''],
    ['Nose frames',`read ${num(dp.nose_frames_read)} · submitted ${num(dp.nose_frames_submitted)} · dropped ${num(dp.nose_frames_dropped)}`],
    ['Exact-once',`last id ${num(eo.last_event_id)} · dup ${num(eo.duplicate_event_ids)} · non-monotonic ${num(eo.non_monotonic_event_ids)}`,
      (eo.duplicate_event_ids>0||eo.non_monotonic_event_ids>0)?'warn':''],
    ['Rust PEP / WFP',`${esc(pep.state||'UNKNOWN')} · provider ${pep.provider_ready?'READY':'UNAVAILABLE'} · host-effect ${pep.host_effect_capable?'CAPABLE':'NOT CAPABLE'}`],
    ['Counters',`in ${num(h.counters?.in_events)} · out ${num(h.counters?.out_events)} · err ${num(h.counters?.errors)} · dropped ${num(h.counters?.dropped)}`],
    ['Traffic',`packets ${num(h.packets_captured)} · flows ${num(h.flows_active)}`],
    ['Screening',(()=>{const e=snap.enforcement||{};return `shield ${e.shield_loaded?'LOADED':'OFF'} · payload-screening ${e.payload_screening?'ON':'OFF'}`})()],
    ['Orphan watch',(()=>{const o=h.endpoint_ownership||{};const s=o.status||'UNKNOWN';return `${esc(s)}${o.foreign_count?` · foreign ${num(o.foreign_count)}`:''}`})()],
  ]);
  const f=snap.forensic||{};
  const ok=f.integrity==='ok';
  $('forensicBody').innerHTML=kv([
    ['Chain integrity',f.integrity?`<span class="pill ${ok?'ok':'bad'}">${esc(f.integrity.toUpperCase())}</span>`:'<span class="pill warn">NO DATA</span>'],
    ['Records',num(f.records)],
    ['Verified',f.verified===true?'<span class="pill ok">YES</span>':(f.verified===false?'<span class="pill bad">NO</span>':'<span class="pill mut">—</span>')],
  ]);
}

let evidenceDoc=null,evidenceAt=0;
async function refreshEvidence(){
  if(evidenceDoc&&Date.now()-evidenceAt<60000)return;
  try{
    const r=await fetch('/api/evidence',{cache:'no-store'});
    if(r.ok){evidenceDoc=await r.json();evidenceAt=Date.now();renderEvidence()}
  }catch(e){/* the panel keeps the last verdict */}
}
function renderEvidence(){
  const el=$('evidenceBody');if(!el||!evidenceDoc)return;
  const d=evidenceDoc;
  const chain=d.forensic_chain||{};
  const chainCell=chain.verified===true?'<span class="pill ok">VERIFIED</span>'
    :(chain.verified===false?'<span class="pill bad">BROKEN</span>':'<span class="pill mut">UNAVAILABLE</span>');
  const val=d.policy_validate||{};
  const valCell=val.valid===true?'<span class="pill ok">VALID</span>'
    :(val.valid===false?'<span class="pill bad">INVALID</span>':'<span class="pill mut">UNAVAILABLE</span>');
  const ver=d.policy_verify||{};const pol=ver.policies||{};
  const polCell=pol.valid===true?'<span class="pill ok">SIGNED</span>'
    :(pol.reason?('<span class="pill warn">'+esc(String(pol.reason))+'</span>'):'<span class="pill mut">UNAVAILABLE</span>');
  const tail=(d.forensic_tail||[]).slice(0,3).map(r=>{
    const parts=['#'+esc(String(r.record_seq??r.seq??'?'))];
    const what=r.rule_name||r.name||r.event_name||r.source_name;
    if(what)parts.push(esc(String(what)));
    if(Number(r.rule_id))parts.push('rule '+esc(String(r.rule_id)));
    if(Number(r.payload_len))parts.push(num(r.payload_len)+' B');
    if(r.verified===true)parts.push('<span class="pill ok">hash ok</span>');
    return parts.join(' · ');
  }).join('<br>');
  const set=d.policy_set||{};
  el.innerHTML=kv([
    ['Hash chain',chainCell+' <span class="small muted">records '+num(chain.records)+' · retained '+num(chain.retained)+'/'+num(chain.capacity_slots)+' · oldest seq '+num(chain.oldest_record_seq)+'</span>'],
    ['Latest records',tail||'<span class="muted small">no records</span>'],
    ['Policy validate',valCell+' <span class="small muted">checked '+num(val.policies_checked)+' · skipped '+num(val.policies_skipped)+'</span>'],
    ['Policy signature',polCell+' <span class="small muted">anchors '+esc(String(pol.anchors||'none'))+' · sidecar '+(pol.sidecar?'present':'absent')+'</span>'],
    ['Policy set',`<span class="mono">${esc(String(set.policies_loaded===undefined?'—':set.policies_loaded))}</span> <span class="small muted">evidence verdicts, never detection gating</span>`],
  ]);
  $('evidenceMeta').textContent='· probed '+relTime(d.generated_at_ms);
  const btn=$('policyReload');
  if(btn){
    const admin=!!(sessionDoc&&sessionDoc.elevated);
    btn.disabled=!admin;
    btn.title=admin?'Reload configs/policies.json into the live verdict set':'requires an elevated session';
    $('policyReloadNote').textContent=admin?'reloads configs/policies.json into the live verdict set':'policy reload is an administrator action';
  }
}
async function reloadPolicies(){
  const btn=$('policyReload');if(!btn||btn.disabled)return;
  btn.disabled=true;btn.textContent='Reloading…';
  try{
    const r=await fetch('/api/policy/reload',{method:'POST',headers:{'X-Aegis-Console':'1'}});
    const body=await r.json().catch(()=>({}));
    evidenceDoc=null;await refreshEvidence();
    $('policyReloadNote').textContent=r.ok?'Policy set reloaded — verdicts re-read'
      :('Policy reload refused: '+String((body.result&&body.result.stderr)||body.reason||r.status)).slice(0,160);
  }catch(e){$('policyReloadNote').textContent=('Policy reload failed: '+e).slice(0,160)}
  finally{btn.textContent='Reload policy set';renderEvidence()}
}

let integrityDoc=null,integrityAt=0;
async function refreshIntegrity(){
  if(integrityDoc&&Date.now()-integrityAt<60000)return;
  try{
    const r=await fetch('/api/integrity',{cache:'no-store'});
    if(r.ok){integrityDoc=await r.json();integrityAt=Date.now();renderIntegrity()}
  }catch(e){/* the panel keeps the last verdict */}
}
function renderIntegrity(){
  const el=$('integrityBody');if(!el||!integrityDoc)return;
  const d=integrityDoc;
  const rd=d.readiness||{};
  const gate=rd.overall_gate===true?'<span class="pill ok">READY</span>'
    :(rd.overall_gate===false?'<span class="pill bad">NOT READY</span>':'<span class="pill mut">UNAVAILABLE</span>');
  const reasons=(rd.failure_reasons||[]).concat(rd.missing||[]);
  const degraded=(rd.degraded_components||[]).map(c=>c.name+' '+String(c.state||'')).join(', ');
  const auth=d.authority_invariant;
  const authCell=auth===true?'<span class="pill ok">HELD</span>'
    :(auth===false?'<span class="pill bad">VIOLATED</span>':'<span class="pill mut">PROBE FAILED</span>');
  const b=d.bridge||{};const l=b.listener||{};
  const brain=b.owner_is_brain===true?'<span class="pill ok">OWNED BY BRAIN</span>'
    :(l.host?('<span class="pill warn">LISTENER, OWNER UNVERIFIED</span>'):'<span class="pill mut">NO LISTENER</span>');
  const addr=(l.process?esc(l.process)+(l.pid?(' pid '+num(l.pid)):''):(l.host?esc(l.host):'no listener'))+(b.port?(' · port '+num(b.port)):'');
  const fed=d.federation||{};const pol=d.policy||{};
  const polRows=(pol.policies_loaded!==undefined)?pol.policies_loaded
    :(Array.isArray(pol.policies)?pol.policies.length:(Array.isArray(pol.rules)?pol.rules.length:'—'));
  el.innerHTML=kv([
    ['Readiness gate',gate+' <span class="small muted">state '+esc(rd.state||'—')+' · rules '+num(rd.rules_loaded)+' · policies '+num(rd.policies_loaded)+'</span>'],
    ['Readiness causes',reasons.length?esc(reasons.slice(0,4).join(', ')):(degraded?esc(degraded):'none'),reasons.length?'warn':'ok'],
    ['Authority invariant',authCell],
    ['Brain channel',brain+' <span class="small muted">'+(b.secret_posture?('auth '+esc(b.secret_posture)):'')+'</span>'],
    ['Brain listener',`<span class="mono">${addr}</span>`],
    ['Federation',esc(String(fed.mode||fed.state||'standalone'))+' <span class="small muted">'+(fed.cluster_enabled?'cluster · nodes '+num(fed.nodes):'single node · clustering off')+'</span>'],
    ['Policy set',`<span class="mono">${esc(String(polRows))}</span> <span class="small muted">evidence verdicts, never detection gating</span>`],
  ]);
  $('integrityMeta').textContent='· probed '+relTime(d.generated_at_ms);
}

let componentsDoc=null,componentsAt=0;
async function refreshComponents(){
  if(componentsDoc&&Date.now()-componentsAt<60000)return;
  try{
    const r=await fetch('/api/components',{cache:'no-store'});
    if(r.ok){componentsDoc=await r.json();componentsAt=Date.now();if(snap)renderComponents()}
  }catch(e){/* keep the snapshot rows */}
}
function renderComponents(){
  const deep=componentsDoc&&componentsDoc.available;
  const rows=(deep?componentsDoc.components:snap.components)||[];
  if(!rows.length){$('compBody').innerHTML='<div class="feed-empty">No component data.</div>';return;}
  const pill=(status,required)=>{const s=String(status).toLowerCase();
    if(s==='running')return 'ok';
    if(s==='stopped'||s==='failed')return required?'bad':'mut';
    if(s==='degraded')return 'warn';
    return 'mut'};
  let html='<div>';
  for(const c of rows){
    const optional=!c.required;
    html+=`<div class="subrow">
      <span><b>${esc(c.name)}</b> <span class="muted small">${esc(c.language)} · v${esc(c.version)}${optional?' · optional':''}</span><br><span class="muted small">${esc(c.role||'')}</span></span>
      <span style="text-align:right"><span class="pill ${pill(c.status,c.required)}">${esc(String(c.status||'unknown').toUpperCase())}</span>
      <div class="muted small">${esc(c.detail||'')}</div></span></div>`;
  }
  html+='</div>';
  html+=deep
    ? `<div class="small muted" style="margin-top:6px">deep probe at ${esc(fmtTime(componentsDoc.generated_at_ms))} — process, listener and service checks (cached 30s)</div>`
    : '<div class="small muted" style="margin-top:6px">fast snapshot view; the deep probe answers within a second (aegisctl components)</div>';
  $('compBody').innerHTML=html;
}

// --- WEB-002 kernel sensor view -------------------------------------------
// Rule ids in forensic records are the daemon's numeric FNV-1a hashes; map
// them back to catalog ids client-side (same algorithm as rule_loader.zig:
// init 0x811c9dc5, xor byte, mul 0x01000193, mask 32-bit).
function fnv1a32(str){let h=0x811c9dc5;for(let i=0;i<str.length;i++){h^=str.charCodeAt(i);h=Math.imul(h,0x01000193)>>>0}return h>>>0}
function ruleNameByHash(){
  const m=new Map();
  for(const r of (snap&&snap.rules)||[]){if(r.rule_id)m.set(fnv1a32(String(r.rule_id)),r)}
  return m;
}
function ruleCell(id,byHash){
  const n=Number(id||0);
  if(!n)return '<span class="muted">—</span>';
  const r=byHash.get(n>>>0);
  return r?`<span class="pill info" title="rule hash ${n}">${esc(r.rule_id)}</span> <span class="small muted">${esc(r.name||'')}</span>`
          :`<span class="muted small" title="rule hash with no catalog match">#${esc(String(n))}</span>`;
}
function kernelFeedTable(title,feed,byHash){
  if(!feed||feed.available===false)return `<div class="feed-empty">${esc(title)} — page unavailable (control plane read failed); counters above are unaffected.</div>`;
  const recs=(feed.records||[]).slice(-12).reverse(); // newest-first, bounded
  const meta=`${num(feed.records_returned)} of ${num(feed.records_matched)} matched · ring ${num(feed.ring_records)} retained · integrity ${esc(feed.integrity)}${feed.truncated?' · truncated (older page of window)':''}`;
  if(!recs.length)return `<div class="feed-empty">${esc(title)} — ${meta}<br>No retained records for this source in the current ring window.</div>`;
  let html=`<div class="small muted" style="margin:10px 0 4px">${esc(title)} — ${meta}</div>`;
  html+='<div class="tbl-wrap"><table><thead><tr><th>Seq</th><th>Event</th><th>Rule</th><th>Payload</th><th>Verified</th></tr></thead><tbody>';
  for(const r of recs){
    html+=`<tr><td class="small">${num(r.record_seq)}</td><td class="small">${num(r.event_id)}</td>
      <td class="small">${ruleCell(r.rule_id,byHash)}</td>
      <td class="small">${r.payload_len?num(r.payload_len)+' B':'—'}</td>
      <td>${r.verified?'<span class="pill ok">YES</span>':'<span class="pill bad">NO</span>'}</td></tr>`;
  }
  return html+'</tbody></table></div>';
}
let kernelDoc=null;
function renderKernel(){
  const s=(snap&&snap.kernel&&snap.kernel.sensors)||{};
  $('kernelMeta').textContent=s.available?`· queue depth ${num(s.depth)} · pushed ${num(s.pushed_total)} · dropped ${num(s.dropped_total)} · shed ${num(s.shed_overload)}`:'· queue.stats unavailable (diagnostic mode)';
  const w=s.wfp,m=s.minifilter;
  const ing={};for(const e of s.ingress||[])ing[e.name]=e;
  const kp=ing.capture_wfp||{},kf=ing.capture_fim||{};
  const wState=w?(w.state==='ok'?'<span class="pill ok">OK</span>':`<span class="pill warn">${esc(w.state||'?')}</span>`):'<span class="pill mut">NO DATA</span>';
  const mState=m?(m.state==='ok'?'<span class="pill ok">OK</span>':`<span class="pill warn">${esc(m.state||'?')}</span>`):'<span class="pill mut">NO DATA</span>';
  const pushed=Number(kp.pushed||0)+Number(kf.pushed||0),dropped=Number(kp.dropped||0)+Number(kf.dropped||0);
  let html='<div class="cards">';
  const wArb=w&&w.mode?` · ${esc(w.mode)}${w.kernel_owned?' (owner)':''}${Number(w.shadow_rows||0)>0?' · shadow '+num(w.shadow_rows):''}${Number(w.nose_shadow_frames||0)>0?' · nose_shadow '+num(w.nose_shadow_frames):''}`:'';
  html+=kpi('WFP payload callout',wState,'',w?`reads ${num(w.reads)} · rows ${num(w.rows)} · last ${num(w.last_bytes)} B${wArb}`:'no wfp block in queue.stats');
  html+=kpi('Minifilter (file/process)',mState,'',m?`reads ${num(m.reads)} · rows ${num(m.rows)} · dropped ${num(m.dropped)}`:'no minifilter block in queue.stats');
  html+=kpi('Kernel ingress pushed',num(pushed),'ok',`wfp ${num(kp.pushed)} · fim ${num(kf.pushed)}`);
  html+=kpi('Kernel ingress dropped',num(dropped),dropped?'warn':'ok',`wfp ${num(kp.dropped)} · fim ${num(kf.dropped)}`);
  html+='</div>';
  $('kernelSensors').innerHTML=html;
  if(!kernelDoc){$('kernelFeeds').innerHTML='<div class="feed-empty">Loading kernel record pages (one forensics.list page per source; server-cached 60s)…</div>';return}
  const byHash=ruleNameByHash();
  const age=kernelDoc.fetched_at_ms?` · page fetched ${relTime(kernelDoc.fetched_at_ms)}`:'';
  const feeds=kernelDoc.feeds||{};
  $('kernelFeeds').innerHTML=
    kernelFeedTable('WFP payload records (wfp_sensor)',feeds.wfp,byHash)
    +kernelFeedTable('File/process records (file_sensor · minifilter)',feeds.file,byHash)
    +`<div class="small muted" style="margin-top:6px">Records newest-first from the retained forensic window${age}.</div>`;
}
function renderQueue(){
  const q=snap.queue||{};const src=q.by_source||[];
  if(!src.length){$('queueTable').innerHTML='<div class="feed-empty">queue.stats unavailable — no per-source counters in this snapshot.</div>';return}
  const total=src.reduce((a,s)=>a+Number(s.pushed||0),0)||1;
  const rows=src.slice().sort((a,b)=>Number(b.pushed||0)-Number(a.pushed||0));
  let html='<div class="tbl-wrap"><table><thead><tr><th>Source</th><th>Ordinal</th><th>Pushed</th><th>Dropped</th><th>Active</th><th>Share</th></tr></thead><tbody>';
  for(const s of rows){
    const pct=(Number(s.pushed||0)/total*100).toFixed(1);
    html+=`<tr><td>${esc(s.name||'—')}</td><td class="mono muted">${num(s.ordinal)}</td>
      <td class="mono">${num(s.pushed)}</td><td class="mono ${Number(s.dropped)>0?'warn':''}">${num(s.dropped)}</td>
      <td class="mono">${num(s.active)}</td><td class="small muted">${pct}%</td></tr>`;
  }
  html+='</tbody></table></div>';
  html+=`<div class="small muted" style="margin-top:8px">depth ${num(q.depth)} (peak ${num(q.depth_peak)}) · queue size ${num(q.queue_size)} · pushed ${num(q.pushed_total)} · dropped ${num(q.dropped_total)}</div>`;
  $('queueTable').innerHTML=html;
}

function renderCorrelation(){
  const x=snap.xdr||{};const hn=x.host_net||{};const inc=x.incidents||[];
  const attempts=Number(hn.join_attempts||0),joined=Number(hn.joined||0);
  const rate=attempts?((joined/attempts)*100).toFixed(2)+'%':'—';
  $('xdrMeta').textContent=[x.xdr_scope?('scope '+x.xdr_scope):'',x.started?('since '+relTime(x.started)):''].filter(Boolean).join(' · ');
  let cards='<div class="cards">';
  cards+=kpi('Network peers seen',num(hn.network_seen),'','host-side peers offered for joining');
  cards+=kpi('Join attempts',num(attempts),'',(joined?num(joined)+' joined':'no joins yet')+' · rate '+rate);
  cards+=kpi('Join misses',num(hn.join_misses),Number(hn.join_misses)>0?'warn':'ok','peers with no host-side evidence');
  cards+=kpi('Pending / deferred',`${num(hn.pending)} / ${num(hn.deferred)}`,'','waiting for the other side of the pair');
  cards+=kpi('Advisory records',num(x.advisories_total),'',`evidence ${num(x.evidence_total)} · dropped ${num(x.observations_dropped)}`);
  cards+=kpi('Receipts',num(x.receipts_recorded),'',`skipped ${num(x.receipts_skipped)} · failed ${num(x.receipts_failed)}`);
  cards+='</div>';
  $('xdrCards').innerHTML=cards;
  if(!inc.length){$('xdrTable').innerHTML='<div class="feed-empty">No correlated incidents yet — this fills when the same entity appears in both host and network evidence.</div>';return}
  let html='<div class="tbl-wrap"><table><thead><tr><th>#</th><th>Entity</th><th>Severity</th><th>Confidence</th><th>Evidence</th><th>Sources</th><th>Decided</th></tr></thead><tbody>';
  for(const i of inc){
    const ent=String(i.entity||'—');const fam=ent.startsWith('v6:')?'IPv6':(ent.startsWith('v4:')?'IPv4':'');
    const name=ent.replace(/^v[46]:/,'');
    const sev=Number(i.severity);
    const sevCls=sev>=4?'low':(sev===3?'medium':(sev===2?'high':'critical'));
    html+=`<tr><td class="mono muted">${num(i.id)}</td>
      <td class="mono">${esc(name)}${fam?` <span class="small muted">${fam}</span>`:''}</td>
      <td><span class="chip sev-${sevCls}" title="daemon severity code ${sev}">${sev}</span></td>
      <td class="mono">${num(i.confidence)}</td>
      <td class="mono">${num(i.evidence)}</td>
      <td class="small muted">${esc((i.source_categories||[]).join(' + ')||'—')} (${num(i.distinct_sources)}/${num(i.source_categories_used)})</td>
      <td class="small muted">${fmtTime(i.decision_made_ms)}<div class="muted">${relTime(i.decision_made_ms)}</div></td></tr>`;
  }
  html+='</tbody></table></div>';
  $('xdrTable').innerHTML=html;
}

// REL-GATE-VIEW-001: read-only release gate board + soak progress.
// release/release-status.json stays the single gate authority; this only
// mirrors it so the operator watches readiness from one page.
function renderRelease(){
  const d=snap.release||{};
  const meta=$('releaseMeta'),cards=$('releaseCards'),box=$('soakBox');
  if(!d.available){meta.textContent='';cards.innerHTML='<div class="feed-empty">release/release-status.json not available — the gate board is not shown rather than guessed.</div>';box.innerHTML='';return}
  meta.textContent=`· gates ${num(d.gates_passed)}/${num(d.gates_total)} · build ${esc(String(d.build_source||'').slice(0,12))} · ${d.shippable?'shippable':'not shippable'}`;
  const gstate=n=>String(n||'').startsWith('PASS')?'ok':'warn';
  let c='<div class="cards">';
  c+=kpi('Gate board',`${num(d.gates_passed)} / ${num(d.gates_total)}`,Number(d.gates_passed)>=Number(d.gates_total)?'ok':'warn','current-head board from release-status.json');
  for(const g of (d.gates||[])){
    const det=String(g.detail||'');
    // Short honest status for the big value; the full detail stays in the
    // tooltip/sub-line. PARTIAL is derived, not invented: the detail text
    // itself lists the NOT_PROVEN items.
    const st=det.startsWith('PASS')?'PASS':(det.indexOf('NOT_PROVEN')>=0?'PARTIAL':det.split(' — ')[0].slice(0,40));
    c+=kpi(g.name.replaceAll('_',' '),esc(st),gstate(det),`<span title="${esc(det)}">${esc(det.slice(0,140))}${det.length>140?'…':''}</span>`);
  }
  c+='</div>';
  cards.innerHTML=c;
  const soak=d.soak||{};
  if(!soak.available){box.innerHTML='<div class="feed-empty">No soak check file yet (admin-evidence/e5-soak-*/check-*.json) — the soak may not be armed. Missing evidence is shown, not guessed.</div>';return}
  const el=Number(soak.elapsed_hours||0),req=Number(soak.required_hours||24);
  const pct=Math.min(100,(el/req)*100);
  const rem=soak.remaining_hours!=null?Number(soak.remaining_hours):Math.max(0,req-el);
  const eta=soak.checked_at?new Date(Date.parse(soak.checked_at)+rem*3600000):null;
  const verdict=String(soak.verdict||'—');
  const vCls=verdict==='PASS'?'ok':(verdict==='IN_PROGRESS'?'warn':'bad');
  let h=`<div class="cards">`;
  h+=kpi('Soak verdict',esc(verdict),vCls,`check ${esc(String(soak.check_file||''))}`);
  h+=kpi('Elapsed',`${el.toFixed(1)} h / ${req.toFixed(0)} h`,'',rem>0?`${rem.toFixed(1)} h remaining`:'window complete');
  h+=kpi('Daemon',esc(String(soak.daemon_state||'—')),String(soak.daemon_state)==='RUNNING'?'ok':'bad',`services ${num(soak.services_running)}/${num(soak.services_total)} RUNNING`);
  h+=kpi('Problems',num(soak.problems),Number(soak.problems)>0?'bad':'ok','monitor-reported problems this check');
  h+='</div>';
  h+=`<div style="height:10px;border-radius:6px;background:#0d1722;border:1px solid var(--line);overflow:hidden;margin:8px 0 4px"><div style="height:100%;width:${pct.toFixed(1)}%;background:${pct>=100?'#34d399':'#38bdf8'}"></div></div>`;
  h+=`<div class="small muted">${pct.toFixed(1)}% of the 24h window${eta?` · projected close ${eta.toLocaleString()}`:''} · started ${esc(String(soak.soak_start||'—'))}</div>`;
  box.innerHTML=h;
}

async function refreshKernel(){
  try{
    const r=await fetch('/api/kernel',{cache:'no-store'});
    if(!r.ok)throw new Error('http '+r.status);
    kernelDoc=await r.json();
  }catch(e){/* keep the last rendered page; counters still render from snapshots */}
  if(snap)renderKernel();
}

let sensorDoc=null;
function adapterLabel(a){
  const s=(a.name||'').replace(String.fromCharCode(92)+'Device'+String.fromCharCode(92)+'NPF_','');
  // Friendly label: the description without the trailing bracketed GUID.
  // The full raw name (GUID included) stays in the option's title tooltip.
  return (a.description||s).replace(/\\s*\\?\\{[0-9A-Fa-f\\-]{8,}\\}\\]?\\s*$/,'')||s;
}
async function refreshSensor(){
  try{
    const r=await fetch('/api/sensor',{cache:'no-store'});
    if(r.ok){sensorDoc=await r.json();renderSensor()}
  }catch(e){/* boundary stays as last known */}
}
function renderSensor(){
  if(!sensorDoc)return;
  const sel=$('sensorPick');const cur=sel.value;
  sel.innerHTML='';
  (sensorDoc.adapters||[]).forEach(a=>{const o=document.createElement('option');o.value=a.name;o.textContent=adapterLabel(a);o.title=a.name||'';sel.appendChild(o)});
  if(cur)sel.value=cur;
  const bound=sensorDoc.bound||'auto';
  // The request is not the truth: health reports the interface the sensor
  // actually started on, so show both and let the operator see the restart.
  const dp=(snap&&snap.health&&snap.health.data_plane)||null;
  let live='';
  if(dp){
    live=' · live iface '+(dp.nose_last_interface_id||'—')+' · frames '+(dp.nose_frames_read==null?'—':dp.nose_frames_read);
    if(dp.nose_interface_loopback)live+=' · LOOPBACK';
  }
  $('sensorBound').textContent='bound: '+bound+(sensorDoc.desired&&sensorDoc.desired!==sensorDoc.bound?' → '+sensorDoc.desired:'')+live;
}
async function bindSensor(iface){
  const note=$('sensorNote');note.textContent='requesting '+iface+'…';
  try{
    const r=await fetch('/api/sensor/bind',{method:'POST',headers:{'Content-Type':'application/json','X-Aegis-Console':'1'},body:JSON.stringify({iface})});
    const doc=await r.json();
    const res=doc.result||{};
    note.textContent=r.ok?('accepted: '+(res.accepted||iface)):('refused: '+(res.error||JSON.stringify(res)));
  }catch(e){note.textContent='bind failed: '+e}
  refreshSensor();
}
$('sensorBind').addEventListener('click',()=>bindSensor($('sensorPick').value));
$('sensorAuto').addEventListener('click',()=>bindSensor('auto'));
$('ruleSave').addEventListener('click',()=>ruleMutation(ruleMode));
$('ruleNew').addEventListener('click',newRule);
$('ruleDelete').addEventListener('click',()=>ruleMutation('delete'));
$('ruleReload').addEventListener('click',async()=>{
  const note=$('ruleNote');note.textContent='reloading rules…';
  try{
    const r=await fetch('/api/rules/reload',{method:'POST',headers:{'X-Aegis-Console':'1'}});
    const doc=await r.json();
    const res=doc.result||{};
    note.textContent=r.ok?('reload OK (exit '+res.exit+') · '+(res.stdout||'').slice(0,180).replace(/\\s+/g,' ')):('reload refused: '+(doc.message||res.stderr||doc.error||''));
  }catch(e){note.textContent='reload failed: '+e}
  refresh();
});
['fRuleId','fName','fCategory','fLayer','fMatch','fRegex'].forEach(id=>$(id).addEventListener('input',()=>{if(id==='fRuleId')$('fRuleId').value=$('fRuleId').value.toUpperCase()}));
fillRuleChoices();
setInterval(refreshSensor,5000);
refreshSensor();

function render(){
  if(!snap)return;
  mode='online';
  renderHeader();renderBanner();renderOverview();renderFeed();renderAlerts();renderKernel();renderQueue();renderCorrelation();renderRelease();renderRules();renderEnforcement();renderSystem();renderComponents();renderSensor();
  // Panels changed height (snapshot filled them): re-run the scroll spy so
  // the highlighted nav link matches what the operator is actually reading.
  syncNav();
}

async function refresh(){
  try{
    const r=await fetch('/api/snapshot',{cache:'no-store'});
    if(!r.ok)throw new Error('http '+r.status);
    snap=await r.json();lastOk=Date.now();fails=0;render();
  }catch(e){
    fails++;mode=fails>=3?'offline':'retrying';
    if(!snap)return;
    renderHeader();renderBanner();
    const b=$('banner');
    if(!b.classList.contains('off')){b.textContent='Connection lost — showing last received data ('+relTime(lastOk)+'). Retrying…';b.classList.add('off')}
  }
}

setInterval(refresh,REFRESH_MS);
['q','sevFilter','stFilter','confirmedOnly','ruleQ'].forEach(id=>$(id).addEventListener('input',()=>{if(snap){renderFeed();if(id==='ruleQ')renderRules()}}));
refreshSession();
refreshCapabilities();
refreshComponents();
setInterval(refreshComponents,60000);
refreshIntegrity();
setInterval(refreshIntegrity,30000);
refreshEvidence();
setInterval(refreshEvidence,30000);
$('policyReload')?.addEventListener('click',reloadPolicies);
refresh();

// Scroll spy: the nav reflects which panel the operator is reading.
const NAV_IDS=['overview','sensor','detection','correlation','release','alerts','kernel','rules','enforcement','operations','system'];
function syncNav(){
  let current=NAV_IDS[0];
  for(const id of NAV_IDS){const el=$(id);if(!el)continue;if(el.getBoundingClientRect().top<=140)current=id}
  document.querySelectorAll('#nav a').forEach(a=>{
    a.classList.toggle('active',a.getAttribute('href')==='#'+current);
  });
}
window.addEventListener('scroll',syncNav,{passive:true});
syncNav();

// WEB-002: kernel record pages are heavy (one ~4s forensics.list page per
// source) and 60s-cached server-side -- fetched on their own slow cadence,
// never in the 3s tick above.
const KERNEL_MS=60000;
setInterval(refreshKernel,KERNEL_MS);
refreshKernel();
</script></body></html>"""


@app.get("/")
def index() -> str:
    return render_template_string(INDEX_HTML)


@app.get("/api/snapshot")
def api_snapshot():
    return jsonify(snapshot())


@app.get("/api/sensor")
def api_sensor():
    data = _read("sensor.adapters")
    if not data:
        return jsonify({"adapters": [], "bound": "", "desired": "", "error": "control plane unavailable"})
    return jsonify(data)


@app.post("/api/sensor/bind")
def api_sensor_bind():
    body = request.get_json(silent=True) or {}
    iface = str(body.get("iface", "")).strip()
    result = _bind_sensor(iface)
    ok = bool(result.get("ok", True)) and not result.get("error")
    return jsonify({"requested": iface, "result": result}), (200 if ok else 403)


# INTEGRITY-VIEW-001: the console showed enforcement and components but not
# the gates an operator is asked about in a review — readiness, the authority
# invariant, the brain channel and federation. They are expensive (a control
# round-trip each, readiness ~1s), so they live here behind a 30s cache and
# the readiness verdict is taken from `aegisctl readiness` itself rather than
# reimplemented.
_INTEGRITY_CACHE: dict[str, Any] = {"at": 0.0, "doc": None}
INTEGRITY_TTL_S = 30.0


def _reset_integrity_cache() -> None:
    _INTEGRITY_CACHE.update({"at": 0.0, "doc": None})


def _readiness_via_cli() -> dict[str, Any] | None:
    result = _run_cli(["readiness"], timeout=60.0)
    if not result.get("ok"):
        return {"available": False, "error": (result.get("stderr") or result.get("error") or "")[:200]}
    try:
        doc = json.loads(result.get("stdout") or "{}")
    except json.JSONDecodeError:
        return {"available": False, "error": "unparseable readiness output"}
    return doc if isinstance(doc, dict) else {"available": False, "error": "unexpected readiness shape"}


@app.get("/api/integrity")
def api_integrity():
    now = time.monotonic()
    cached = _INTEGRITY_CACHE.get("doc")
    if cached and now - float(_INTEGRITY_CACHE.get("at", 0.0)) < INTEGRITY_TTL_S:
        return jsonify(cached)
    try:
        authority = bool(verify_authority_invariant())
    except Exception:  # noqa: BLE001 - unknown is honest, never "held"
        authority = None
    try:
        bridge = bridge_diagnostic()
    except Exception:  # noqa: BLE001
        bridge = {}
    doc = {
        "schema": "aegis.integrity.v1",
        "generated_at_ms": int(time.time() * 1000),
        "readiness": _readiness_via_cli(),
        "authority_invariant": authority,
        "bridge": bridge,
        "federation": _read("federation.status"),
        "policy": _read("policy.list"),
    }
    _INTEGRITY_CACHE.update({"at": now, "doc": doc})
    return jsonify(doc)


# COMPONENTS-PROBE-001: the snapshot path is deliberately cheap (health +
# path checks), which leaves brain/mouth/bridge at "unknown" whenever the
# health doc carries no opinion about them. The console deserves the truth,
# so the deep probe (process/listener/service) lives here, cached: it costs
# ~4s and is polled every 60s instead of every snapshot tick.
_COMPONENTS_CACHE: dict[str, Any] = {"at": 0.0, "doc": None}
COMPONENTS_TTL_S = 30.0


def _reset_components_cache() -> None:
    _COMPONENTS_CACHE.update({"at": 0.0, "doc": None})


@app.get("/api/components")
def api_components():
    now = time.monotonic()
    cached = _COMPONENTS_CACHE.get("doc")
    if cached and now - float(_COMPONENTS_CACHE.get("at", 0.0)) < COMPONENTS_TTL_S:
        return jsonify(cached)
    try:
        # Same normalized document `aegisctl components` probes with: the raw
        # daemon doc lacks the merged state/subsystem view the probe needs.
        health = get_health_payload()
        rows = components_status(health if isinstance(health, dict) else {}, deep=True)
    except Exception as exc:  # noqa: BLE001 - the panel degrades, never invents
        return jsonify({"schema": "aegis.components.v1", "available": False, "error": str(exc)[:200], "components": []})
    doc = {
        "schema": "aegis.components.v1",
        "available": True,
        "probe": "deep",
        "generated_at_ms": int(time.time() * 1000),
        "components": rows,
    }
    _COMPONENTS_CACHE.update({"at": now, "doc": doc})
    return jsonify(doc)


@app.get("/api/session")
def api_session():
    return jsonify({"schema": "aegis.session.v1", **capabilities.session()})


@app.get("/api/capabilities")
def api_capabilities():
    # CAPABILITY-MAP-001: the console's own action map, generated from the
    # same rows the suite pins against the CLI.
    return jsonify(
        {
            "schema": "aegis.capabilities.v1",
            "session": capabilities.session(),
            "groups": [
                {"name": label, "items": rows}
                for label, rows in capabilities.by_group()
            ],
        }
    )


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
    mutation_ok = bool(result.get("ok"))
    reload_result = _run_cli(["rules", "reload"]) if mutation_ok else None
    reload_ok = bool(reload_result and reload_result.get("ok"))
    partial = mutation_ok and not reload_ok
    payload = {
        "schema": "aegis.rules.mutation.v1",
        "ok": mutation_ok and reload_ok,
        "partial": partial,
        "op": op,
        "rule_id": rule_id,
        "result": result,
        "reload": reload_result,
    }
    if partial:
        # W1-01: the file write succeeded but the live reload did not. Never
        # report this as a clean 200; make the partial-success state explicit.
        payload["error"] = "reload_failed"
        payload["message"] = (
            "rule change was written but the live rules reload failed; "
            "the running rules may be stale"
        )
    return jsonify(payload), (200 if mutation_ok and reload_ok else 409)


# EVIDENCE-VIEW-001: the chain-of-custody surfaces existed only as CLI text
# in the Operations list. They are the two things a reviewer asks about, so
# they get a panel: forensic ring + hash-chain verdict, and the policy set's
# own verdicts (validate/verify) with the one admin action that exists.
_EVIDENCE_CACHE: dict[str, Any] = {"at": 0.0, "doc": None}
EVIDENCE_TTL_S = 30.0


def _reset_evidence_cache() -> None:
    _EVIDENCE_CACHE.update({"at": 0.0, "doc": None})


def _run_cli_json(args: list[str], timeout: float = 60.0) -> dict[str, Any] | None:
    result = _run_cli(args, timeout=timeout)
    if not result.get("ok"):
        return {"available": False, "error": (result.get("stderr") or "")[:200]}
    try:
        doc = json.loads(result.get("stdout") or "{}")
    except json.JSONDecodeError:
        return {"available": False, "error": "unparseable output"}
    return doc if isinstance(doc, dict) else {"available": False, "error": "unexpected shape"}


@app.get("/api/evidence")
def api_evidence():
    now = time.monotonic()
    cached = _EVIDENCE_CACHE.get("doc")
    if cached and now - float(_EVIDENCE_CACHE.get("at", 0.0)) < EVIDENCE_TTL_S:
        return jsonify(cached)
    forensic = _run_cli_json(["forensics", "verify", "--json"])
    records = _run_cli_json(["forensics", "list", "--limit", "5", "--json"])
    doc = {
        "schema": "aegis.evidence.v1",
        "generated_at_ms": int(time.time() * 1000),
        "forensic_chain": forensic,
        "forensic_tail": (records or {}).get("records", [])[:5],
        "policy_validate": _run_cli_json(["policy", "validate"]),
        "policy_verify": _run_cli_json(["policy", "verify"]),
        "policy_set": _read("policy.list"),
    }
    # Only cache a probe that actually reached the daemon: a transient CLI
    # failure must not pin UNAVAILABLE on the panel for the whole TTL.
    if (forensic or {}).get("available") is not False:
        _EVIDENCE_CACHE.update({"at": now, "doc": doc})
    return jsonify(doc)


@app.post("/api/policy/reload")
def api_policy_reload():
    refusal = _admin_gate("aegisctl policy reload")
    if refusal is not None:
        return jsonify(refusal), 403
    _reset_evidence_cache()
    return jsonify({"schema": "aegis.policy.reload.v1", "result": _run_cli(["policy", "reload"])})


@app.post("/api/rules/reload")
def api_rules_reload():
    refusal = _admin_gate("aegisctl rules reload")
    if refusal is not None:
        return jsonify(refusal), 403
    return jsonify({"schema": "aegis.rules.reload.v1", "result": _run_cli(["rules", "reload"])})


@app.get("/api/kernel")
def api_kernel():
    # WEB-002: kernel sensor view. Counters are live; record pages are
    # cached server-side (60s) because each forensics.list page costs a
    # retained-window scan + hash-chain verify.
    return jsonify(_kernel_payload())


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
