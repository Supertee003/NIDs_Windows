#!/usr/bin/env python3
"""One read-only survey of every moving part, with a budget ledger and forecast.

Why this exists (CENSUS-001)
----------------------------
Every failure this project has paid for was found late, not found wrong:

  * a soak ended with `queue_dropped_total` past its budget while nothing was
    watching the rate, so the window was already lost hours before the gate ran,
  * `queue.stats` carried `by_source` attribution that no gate ever reconciled
    against `dropped_total`, so a drop with no source attached would have read
    exactly like a drop with a source,
  * the answer to "how much of anything do we have?" lived in a different
    command per subsystem (SCM, pipe, psutil, git, docs/gates) and nobody ran
    all of them on the same clock.

This tool takes one sample of every subsystem on one clock and answers three
questions in one document:

  1. **What do we have?** services, drivers, boot task, daemon subsystems,
     process footprint, storage footprint, queue geometry, gate board, evidence
     and truth state.
  2. **How fast is it being consumed?** every counter is compared with the
     previous snapshot in `admin-evidence/census/`, giving rows/hour, headroom,
     `eta_hours` to budget exhaustion, and the projected value at the horizon.
  3. **Is anything lying to us?** fail-closed checks that turn a silent
     problem into a named alert: an unreadable counter, a counter that went
     backwards (process restart), a drop total that no `by_source` row
     accounts for, a queue peak that nearly filled, a service not RUNNING, a
     degraded daemon, low disk/RAM, a stale truth map.

Everything is read-only: `sc query`, the Windows-ACL control pipe (read
commands only), psutil, and file/git reads. It performs no host effect and
never restarts, reconfigures or writes inside a service directory, so it is
safe to run inside a soak window.

Usage:
    python tools/system_census.py
    python tools/system_census.py --json admin-evidence/census/census.json
    python tools/system_census.py --budget queue_dropped_total=2000
    python tools/system_census.py --since 2026-12-03T20:17:17 --horizon-hours 24

Exit codes:
    0  OK        every check passed
    1  WARN      no failure yet, but a budget is trending into failure
    3  CRITICAL  a failure is happening now (or the sample is unusable)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS = pathlib.Path(__file__).resolve().parent
SNAPSHOT_DIR = ROOT / "admin-evidence" / "census"

SERVICES = ("AegisNids", "AegisAggregator", "AegisWfp", "AegisMinifilter")
BOOT_TASK = "AegisBootSequence"
INSTALL_DIR = pathlib.Path(r"C:\Program Files\AEGIS NIDS")

# Every counter whose growth means rows were lost. Mirrors
# tools/host_soak_check.py; a new counter must land in both places or the two
# gates disagree about what "loss" means.
LOSS_COUNTERS = (
    "queue_dropped_total",
    "nose_frames_rejected",
    "nose_frames_dropped",
    "nose_pipe_errors",
    "minifilter_ring_dropped",
    "minifilter_pipeline_dropped",
)
SHED_COUNTERS = ("shed_overload", "source_quota_shed")

WARN_RATIO_DEFAULT = 0.70
HEADROOM_WARN = 0.85
HEADROOM_CRITICAL = 0.98
DISK_WARN_GB = 5.0
DISK_CRITICAL_GB = 1.0
RAM_WARN_RATIO = 0.10


# ── collectors (read-only) ────────────────────────────────────────────────


def _num(value):
    """A counter we can reason about, or None (fail-closed, never 0)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    return None


def _run(argv: list[str], timeout: int = 30) -> str:
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:  # noqa: BLE001
        return f"ERROR {type(exc).__name__}: {exc}"
    return proc.stdout + proc.stderr


def _send(command: str) -> dict:
    """One read-only daemon query over the ACL-protected named pipe."""
    try:
        if str(TOOLS) not in sys.path:
            sys.path.insert(0, str(TOOLS))
        from aegisctl.client import AegisClient  # noqa: PLC0415

        payload = AegisClient().send(command)
    except Exception as exc:  # noqa: BLE001 - a dead daemon is a result
        return {"error": f"{type(exc).__name__}: {exc}"}
    body = payload.get("data") or payload
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            return {"error": "daemon returned a non-JSON payload"}
    return body if isinstance(body, dict) else {}


_STATE_CODES = {1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING"}


def service_states() -> dict[str, str]:
    states: dict[str, str] = {}
    for name in SERVICES:
        out = _run(["sc.exe", "query", name])
        state = "QUERY_FAILED"
        for line in out.splitlines():
            if "STATE" not in line:
                continue
            for token in line.split():
                if token.isdigit():
                    state = _STATE_CODES.get(int(token), "UNKNOWN")
                    break
        states[name] = state
    return states


def service_start_modes() -> dict[str, str]:
    """START_TYPE per service: a demand-start daemon is the boot model."""
    modes: dict[str, str] = {}
    for name in SERVICES:
        out = _run(["sc.exe", "qc", name])
        mode = "UNKNOWN"
        for line in out.splitlines():
            if "START_TYPE" not in line:
                continue
            upper = line.upper()
            if "DEMAND_START" in upper:
                mode = "DEMAND_START"
            elif "AUTO_START" in upper:
                mode = "AUTO_START"
            elif "DISABLED" in upper:
                mode = "DISABLED"
        modes[name] = mode
    return modes


def boot_task() -> dict:
    out = _run(["schtasks.exe", "/query", "/tn", BOOT_TASK, "/fo", "LIST", "/v"])
    if "ERROR" in out or "cannot find" in out.lower():
        return {"present": False, "state": "MISSING"}
    state, last_result = "UNKNOWN", "UNKNOWN"
    for line in out.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0].lower().startswith(("status", "สถานะ")):
            state = " ".join(fields[1:]) or "UNKNOWN"
        if "result" in fields[0].lower() or "ผลลัพธ์" in fields[0].lower():
            last_result = " ".join(fields[1:]) or "UNKNOWN"
    return {"present": True, "state": state, "last_result": last_result}


def host_facts() -> dict:
    facts: dict = {"psutil": False}
    try:
        import psutil  # noqa: PLC0415
    except ImportError:
        return facts
    facts["psutil"] = True
    try:
        facts["cpu_count"] = psutil.cpu_count(logical=True)
        facts["cpu_percent_1s"] = psutil.cpu_percent(interval=1.0)
        mem = psutil.virtual_memory()
        facts["ram_total_gb"] = round(mem.total / 1024**3, 2)
        facts["ram_available_gb"] = round(mem.available / 1024**3, 2)
        facts["ram_used_ratio"] = round(mem.percent / 100.0, 4)
        facts["boot_time"] = dt.datetime.fromtimestamp(
            psutil.boot_time()
        ).isoformat(timespec="seconds")
        volumes = []
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            volumes.append(
                {
                    "mount": part.mountpoint,
                    "total_gb": round(usage.total / 1024**3, 2),
                    "free_gb": round(usage.free / 1024**3, 2),
                    "used_ratio": round(usage.percent / 100.0, 4),
                }
            )
        facts["volumes"] = volumes
    except Exception as exc:  # noqa: BLE001
        facts["error"] = f"{type(exc).__name__}: {exc}"
    return facts


def process_facts(pid) -> dict:
    if not isinstance(pid, int):
        return {"available": False, "reason": "daemon pid unavailable"}
    try:
        import psutil  # noqa: PLC0415

        proc = psutil.Process(pid)
        with proc.oneshot():
            return {
                "available": True,
                "pid": pid,
                "rss_mb": round(proc.memory_info().rss / 1024**2, 1),
                "vms_mb": round(proc.memory_info().vms / 1024**2, 1),
                "threads": proc.num_threads(),
                "handles": getattr(proc, "num_handles", lambda: None)(),
                "created_at": dt.datetime.fromtimestamp(proc.create_time()).isoformat(
                    timespec="seconds"
                ),
            }
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"{type(exc).__name__}: {exc}"}


def storage_facts(roots: list[pathlib.Path], max_files: int = 20000) -> list[dict]:
    """File count and bytes per root, bounded so a huge log dir cannot hang."""
    rows: list[dict] = []
    for root in roots:
        if not root.exists():
            rows.append({"path": str(root), "exists": False})
            continue
        files = 0
        total = 0
        truncated = False
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                entries = list(current.iterdir())
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_dir():
                        stack.append(entry)
                        continue
                    stat = entry.stat()
                except OSError:
                    continue
                files += 1
                total += stat.st_size
                if files >= max_files:
                    truncated = True
                    break
            if truncated:
                break
        rows.append(
            {
                "path": str(root),
                "exists": True,
                "files": files,
                "bytes": total,
                "mb": round(total / 1024**2, 1),
                "truncated": truncated,
            }
        )
    return rows


def repo_facts() -> dict:
    facts: dict = {}
    facts["head"] = _run(["git", "rev-parse", "HEAD"]).strip()
    try:
        if str(TOOLS) not in sys.path:
            sys.path.insert(0, str(TOOLS))
        from truth import SOURCE_PATHS  # noqa: PLC0415

        facts["source_commit"] = _run(
            ["git", "log", "-1", "--format=%H", "--", *SOURCE_PATHS]
        ).strip()
    except Exception as exc:  # noqa: BLE001
        facts["source_commit"] = None
        facts["source_error"] = f"{type(exc).__name__}: {exc}"
    facts["dirty_paths"] = [
        line for line in _run(["git", "status", "--porcelain"]).splitlines() if line
    ]
    verify = subprocess.run(
        [sys.executable, "tools/truth.py", "verify"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    facts["truth_verify_exit"] = verify.returncode
    facts["truth_verify_ok"] = verify.returncode == 0
    return facts


def board_facts() -> dict:
    facts: dict = {}
    board = ROOT / "docs" / "gates" / "T20_100pct_audit.json"
    if board.exists():
        try:
            data = json.loads(board.read_text(encoding="utf-8"))
            release = data.get("release") or {}
            facts["release"] = {
                "shippable": release.get("shippable"),
                "open": release.get("open") or [],
                "waived": release.get("waived") or [],
                "commit": data.get("commit"),
            }
        except ValueError as exc:
            facts["release"] = {"error": f"unreadable board: {exc}"}
    else:
        facts["release"] = {"error": "docs/gates/T20_100pct_audit.json missing"}
    index = ROOT / "EVIDENCE_INDEX.json"
    if index.exists():
        try:
            data = json.loads(index.read_text(encoding="utf-8"))
            facts["evidence_entries"] = len(data.get("evidence") or [])
            facts["evidence_levels"] = data.get("evidence_level_summary") or {}
        except ValueError as exc:
            facts["evidence_error"] = f"unreadable evidence index: {exc}"
    return facts


# ── pure analysis (what the tests pin) ────────────────────────────────────


def observe(health: dict, queue: dict) -> dict:
    """Flatten one sample into named counters. Missing stays None."""
    out: dict = {}
    integrity = (health or {}).get("data_integrity") or {}
    for name in LOSS_COUNTERS:
        out[name] = _num(integrity.get(name))
    for name in SHED_COUNTERS:
        out[name] = _num((queue or {}).get(name))
    for name in ("dropped_total", "pushed_total", "depth", "depth_peak", "queue_size"):
        out[name] = _num((queue or {}).get(name))
    return out


def reconcile(queue: dict) -> dict:
    """Reconcile `dropped_total` with the per-source rows that must explain it.

    This is the check that would have named the 2026-12-03 ETW shed at its
    first sample instead of at hour 24: a drop total with no `by_source` row
    behind it is unattributed loss, and it is critical, not cosmetic.
    """
    dropped = _num((queue or {}).get("dropped_total"))
    by_source = (queue or {}).get("by_source")
    if dropped is None:
        return {
            "ok": False,
            "reason": "queue.stats carries no numeric dropped_total",
            "attributed": None,
            "unattributed": None,
            "by_source": {},
        }
    if not isinstance(by_source, list) or not by_source:
        return {
            "ok": False,
            "reason": "queue.stats carries no by_source attribution",
            "attributed": None,
            "unattributed": None,
            "by_source": {},
        }
    per: dict[str, int] = {}
    attended = 0.0
    usable = False
    for row in by_source:
        if not isinstance(row, dict):
            continue
        name = row.get("name") or str(row.get("ordinal"))
        value = _num(row.get("dropped"))
        if value is None:
            continue
        usable = True
        if value:
            per[str(name)] = int(value)
        attended += value
    if not usable:
        return {
            "ok": False,
            "reason": "by_source rows carry no numeric dropped field",
            "attributed": None,
            "unattributed": None,
            "by_source": {},
        }
    unattributed = dropped - attended
    return {
        "ok": unattributed == 0,
        "reason": None if unattributed == 0 else "drops with no source attached",
        "attributed": attended,
        "unattributed": unattributed,
        "by_source": per,
    }


def growth_rate_per_hour(current, previous, current_at, previous_at):
    """Rows/hour between two samples, or None when it cannot be computed."""
    if _num(current) is None or _num(previous) is None:
        return None
    if current_at is None or previous_at is None:
        return None
    hours = (current_at - previous_at).total_seconds() / 3600.0
    if hours <= 0:
        return None
    return (float(current) - float(previous)) / hours


def project(name: str, value, budget, rate, horizon_h: float) -> dict:
    """One counter's ledger row: spent, headroom, rate, eta, projection."""
    entry: dict = {
        "name": name,
        "value": value,
        "budget": budget,
        "headroom": None,
        "used_ratio": None,
        "rate_per_hour": round(rate, 3) if isinstance(rate, (int, float)) else None,
        "eta_hours": None,
        "projected_at_horizon": None,
    }
    if _num(value) is None:
        return entry
    if isinstance(budget, (int, float)) and budget >= 0:
        entry["headroom"] = budget - value
        entry["used_ratio"] = round(value / budget, 4) if budget else None
    if isinstance(rate, (int, float)) and rate > 0:
        remaining = (budget - value) if isinstance(budget, (int, float)) else None
        if remaining is not None:
            entry["eta_hours"] = round(remaining / rate, 2) if remaining > 0 else 0.0
        entry["projected_at_horizon"] = round(value + rate * horizon_h, 1)
    elif isinstance(rate, (int, float)):
        entry["projected_at_horizon"] = round(value + rate * horizon_h, 1)
    return entry


def _alert(severity: str, code: str, subject: str, message: str) -> dict:
    return {
        "severity": severity,
        "code": code,
        "subject": subject,
        "message": message,
    }


def evaluate(
    *,
    counters: dict,
    previous_counters: dict | None,
    budgets: dict,
    services: dict,
    health: dict,
    queue: dict,
    attribution: dict,
    host: dict,
    process: dict,
    repo: dict,
    horizon_h: float,
    warn_ratio: float = WARN_RATIO_DEFAULT,
    elapsed_h: float | None = None,
    uptime_h: float | None = None,
    now: dt.datetime | None = None,
) -> tuple[list[dict], list[dict]]:
    """Return (alerts, ledger). Pure, so every rule below is testable.

    `now` exists so a test can pin a rate instead of racing the wall clock.
    """
    alerts: list[dict] = []
    ledger: list[dict] = []
    now = now or dt.datetime.now()

    rate_hours: dict[str, float | None] = {}
    if previous_counters:
        previous_at = previous_counters.get("_checked_at")
        previous_dt = (
            dt.datetime.fromisoformat(previous_at) if previous_at else None
        )
        for name in list(LOSS_COUNTERS) + list(SHED_COUNTERS):
            rate_hours[name] = growth_rate_per_hour(
                counters.get(name),
                previous_counters.get(name),
                now,
                previous_dt,
            )

    for name in list(LOSS_COUNTERS) + list(SHED_COUNTERS):
        value = counters.get(name)
        if value is None:
            alerts.append(
                _alert(
                    "critical",
                    "COUNTER_UNAVAILABLE",
                    name,
                    f"{name} is missing or non-numeric in the live payload; "
                    "an unread counter is not evidence of zero loss",
                )
            )
            continue
        previous_value = (previous_counters or {}).get(name)
        if _num(previous_value) is not None and _num(value) is not None:
            if float(value) < float(previous_value):
                alerts.append(
                    _alert(
                        "critical",
                        "COUNTER_REGRESSION",
                        name,
                        f"{name} went backwards ({value} < {previous_value}): the "
                        "process restarted, so every delta in this window is meaningless",
                    )
                )
        budget = budgets.get(name, 0)
        entry = project(name, value, budget, rate_hours.get(name), horizon_h)
        ledger.append(entry)
        if isinstance(budget, (int, float)) and budget >= 0:
            if value > budget:
                alerts.append(
                    _alert(
                        "critical",
                        "BUDGET_EXCEEDED",
                        name,
                        f"{name}={value} is over its budget {budget}",
                    )
                )
            elif budget > 0 and value / budget >= warn_ratio:
                alerts.append(
                    _alert(
                        "warn",
                        "BUDGET_TRENDING",
                        name,
                        f"{name}={value}/{budget} ({value / budget:.0%} spent)"
                        + (
                            f", eta {entry['eta_hours']}h at {entry['rate_per_hour']}/h"
                            if entry["eta_hours"] is not None
                            else ""
                        ),
                    )
                )
            projected = entry["projected_at_horizon"]
            if (
                isinstance(projected, (int, float))
                and projected > budget
                and value <= budget
                and budget > 0
            ):
                alerts.append(
                    _alert(
                        "warn",
                        "BUDGET_FORECAST",
                        name,
                        f"{name} projects to {projected} in {horizon_h}h "
                        f"(budget {budget})",
                    )
                )

    if not attribution.get("ok"):
        unattributed = attribution.get("unattributed")
        alerts.append(
            _alert(
                "critical",
                "ATTRIBUTION_GAP",
                "queue.dropped_total",
                attribution.get("reason")
                + (
                    f": dropped_total={counters.get('dropped_total')} but "
                    f"by_source explains {attribution.get('attributed')} "
                    f"(unattributed {unattributed})"
                    if unattributed is not None
                    else ""
                ),
            )
        )

    for name, state in services.items():
        if state != "RUNNING":
            alerts.append(
                _alert("critical", "SERVICE_NOT_RUNNING", name, f"{name} is {state}")
            )

    if "error" in health:
        alerts.append(
            _alert("critical", "DAEMON_UNREACHABLE", "health", health["error"])
        )
    else:
        if health.get("degraded") is True or str(health.get("state", "")).upper() == (
            "DEGRADED"
        ):
            alerts.append(
                _alert(
                    "critical",
                    "DAEMON_DEGRADED",
                    "health",
                    f"daemon reports DEGRADED (state={health.get('state')}, "
                    f"runtime_state={health.get('runtime_state')})",
                )
            )
    if elapsed_h is not None and uptime_h is not None and uptime_h + 0.05 < elapsed_h:
        alerts.append(
            _alert(
                "critical",
                "DAEMON_RESTART",
                "uptime",
                f"daemon uptime {uptime_h:.2f}h is shorter than the "
                f"{elapsed_h:.2f}h window (the process restarted inside it)",
            )
        )

    queue_size = counters.get("queue_size")
    depth_peak = counters.get("depth_peak")
    depth = counters.get("depth")
    if _num(queue_size) and _num(depth_peak) and queue_size > 0:
        fill = depth_peak / queue_size
        if fill >= HEADROOM_CRITICAL:
            alerts.append(
                _alert(
                    "critical",
                    "QUEUE_HEADROOM",
                    "depth_peak",
                    f"queue peak {depth_peak}/{queue_size} ({fill:.0%}) left no headroom",
                )
            )
        elif fill >= HEADROOM_WARN:
            alerts.append(
                _alert(
                    "warn",
                    "QUEUE_HEADROOM",
                    "depth_peak",
                    f"queue peak {depth_peak}/{queue_size} ({fill:.0%}) is close to "
                    "the size where the backlog starts shedding",
                )
            )
    if _num(queue_size) and _num(depth) and queue_size > 0 and depth / queue_size >= 0.25:
        alerts.append(
            _alert(
                "warn",
                "QUEUE_BACKLOG",
                "depth",
                f"queue depth {depth}/{queue_size} right now ({depth / queue_size:.0%})",
            )
        )

    volumes = host.get("volumes") or []
    for volume in volumes:
        free = volume.get("free_gb")
        if not isinstance(free, (int, float)):
            continue
        if free < DISK_CRITICAL_GB:
            alerts.append(
                _alert(
                    "critical",
                    "DISK_LOW",
                    volume.get("mount", "?"),
                    f"{free} GiB free",
                )
            )
        elif free < DISK_WARN_GB:
            alerts.append(
                _alert("warn", "DISK_LOW", volume.get("mount", "?"), f"{free} GiB free")
            )
    ram_available = host.get("ram_available_gb")
    ram_total = host.get("ram_total_gb")
    if isinstance(ram_available, (int, float)) and isinstance(ram_total, (int, float)):
        if ram_total > 0 and ram_available / ram_total < RAM_WARN_RATIO:
            alerts.append(
                _alert(
                    "warn",
                    "RAM_LOW",
                    "host",
                    f"{ram_available} GiB of {ram_total} GiB available",
                )
            )

    if not process.get("available"):
        alerts.append(
            _alert(
                "warn",
                "PROCESS_UNREADABLE",
                "aegis",
                str(process.get("reason") or "process footprint unavailable"),
            )
        )
    else:
        previous_rss = (previous_counters or {}).get("_rss_mb")
        rss = process.get("rss_mb")
        if (
            isinstance(previous_rss, (int, float))
            and isinstance(rss, (int, float))
            and previous_rss > 0
        ):
            growth = rss / previous_rss - 1.0
            if growth > 0.20 and rss - previous_rss > 128:
                alerts.append(
                    _alert(
                        "warn",
                        "PROCESS_RSS_GROWTH",
                        "aegis",
                        f"RSS {previous_rss} MB -> {rss} MB ({growth:+.0%}) since the "
                        "previous sample; a leak projects to exhaustion",
                    )
                )

    if repo.get("truth_verify_ok") is False:
        alerts.append(
            _alert(
                "warn",
                "TRUTH_STALE",
                "truth",
                f"tools/truth.py verify exited {repo.get('truth_verify_exit')}",
            )
        )

    return alerts, ledger


def verdict(alerts: list[dict]) -> tuple[str, int]:
    if any(a["severity"] == "critical" for a in alerts):
        return "CRITICAL", 3
    if any(a["severity"] == "warn" for a in alerts):
        return "WARN", 1
    return "OK", 0


# ── snapshot I/O ──────────────────────────────────────────────────────────


def previous_snapshot(directory: pathlib.Path, exclude: pathlib.Path | None = None):
    if not directory.exists():
        return None
    files = sorted(
        (path for path in directory.glob("census-*.json")),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    for path in files:
        if exclude is not None and path.resolve() == exclude.resolve():
            continue
        return path
    return None


def load_previous(path: pathlib.Path | None) -> dict | None:
    if path is None:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    counters = dict(data.get("counters") or {})
    counters["_checked_at"] = data.get("checked_at")
    counters["_elapsed_hours"] = data.get("elapsed_hours")
    counters["_rss_mb"] = (data.get("process") or {}).get("rss_mb")
    return counters


def write_snapshot(path: pathlib.Path, snapshot: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


# ── main ──────────────────────────────────────────────────────────────────


def _parse_budgets(overrides: list[str], loss_budget: int, shed_budget: int) -> dict:
    budgets = {name: loss_budget for name in LOSS_COUNTERS}
    for name in SHED_COUNTERS:
        budgets[name] = shed_budget
    for item in overrides:
        if "=" not in item:
            raise SystemExit(f"--budget expects name=value, got {item!r}")
        name, _, raw = item.partition("=")
        try:
            budgets[name.strip()] = int(raw)
        except ValueError:
            raise SystemExit(f"--budget value must be an integer, got {raw!r}") from None
    return budgets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", type=pathlib.Path, default=None, help="snapshot path")
    parser.add_argument("--no-write", action="store_true", help="survey without writing")
    parser.add_argument("--loss-budget", type=int, default=3500)
    parser.add_argument("--shed-budget", type=int, default=20000)
    parser.add_argument(
        "--budget",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="override one counter's budget (repeatable)",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="window start (ISO-8601 local) to check for a restart inside it",
    )
    parser.add_argument("--horizon-hours", type=float, default=24.0)
    parser.add_argument("--warn-ratio", type=float, default=WARN_RATIO_DEFAULT)
    parser.add_argument("--previous", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    now = dt.datetime.now()
    snapshot_path = args.json
    if snapshot_path is None and not args.no_write:
        stamp = now.strftime("%Y%m%dT%H%M%S")
        snapshot_path = SNAPSHOT_DIR / f"census-{stamp}.json"

    previous_path = args.previous or previous_snapshot(SNAPSHOT_DIR, snapshot_path)
    previous = load_previous(previous_path)

    status = _send("status")
    health = _send("health")
    queue = _send("queue.stats")
    metrics = _send("metrics.snapshot")

    counters = observe(health, queue)
    attribution = reconcile(queue)
    services = service_states()
    start_modes = service_start_modes()
    host = host_facts()
    process = process_facts((health or {}).get("pid"))
    repo = repo_facts()
    board = board_facts()

    storage = storage_facts(
        [ROOT / "logs", ROOT / "admin-evidence", INSTALL_DIR / "logs", INSTALL_DIR / "runtime"]
    )

    uptime_ms = (health or {}).get("uptime_ms") or (status or {}).get("uptime_ms")
    uptime_h = uptime_ms / 3_600_000 if isinstance(uptime_ms, (int, float)) else None

    elapsed_h = None
    if args.since:
        try:
            started = dt.datetime.fromisoformat(args.since)
            elapsed_h = (now - started).total_seconds() / 3600.0
        except ValueError:
            print(f"could not parse --since: {args.since!r}", file=sys.stderr)
            return 3

    budgets = _parse_budgets(args.budget, args.loss_budget, args.shed_budget)
    live_budget = ((health or {}).get("data_integrity") or {}).get("loss_budget")
    if isinstance(live_budget, (int, float)) and not args.budget:
        budgets["queue_dropped_total"] = int(live_budget)

    alerts, ledger = evaluate(
        counters=counters,
        previous_counters=previous,
        budgets=budgets,
        services=services,
        health=health,
        queue=queue,
        attribution=attribution,
        host=host,
        process=process,
        repo=repo,
        horizon_h=args.horizon_hours,
        warn_ratio=args.warn_ratio,
        elapsed_h=elapsed_h,
        uptime_h=uptime_h,
    )
    label, code = verdict(alerts)

    snapshot = {
        "tool": "system_census",
        "schema": 1,
        "checked_at": now.isoformat(timespec="seconds"),
        "verdict": label,
        "exit_code": code,
        "since": args.since,
        "elapsed_hours": round(elapsed_h, 2) if elapsed_h is not None else None,
        "horizon_hours": args.horizon_hours,
        "previous_snapshot": str(previous_path) if previous_path else None,
        "budgets": budgets,
        "counters": counters,
        "attribution": attribution,
        "ledger": ledger,
        "services": services,
        "start_modes": start_modes,
        "boot_task": boot_task(),
        "daemon": {
            "state": (status or {}).get("state"),
            "health_state": (health or {}).get("state"),
            "degraded": (health or {}).get("degraded"),
            "uptime_hours": round(uptime_h, 2) if uptime_h is not None else None,
            "pid": (health or {}).get("pid"),
            "subsystems": (health or {}).get("subsystems") or [],
            "deps": (health or {}).get("deps") or [],
            "metrics": metrics if "error" not in metrics else metrics,
        },
        "queue": {
            "depth": (queue or {}).get("depth"),
            "depth_peak": (queue or {}).get("depth_peak"),
            "queue_size": (queue or {}).get("queue_size"),
            "pushed_total": (queue or {}).get("pushed_total"),
            "by_source": (queue or {}).get("by_source") or [],
            "error": (queue or {}).get("error"),
        },
        "host": host,
        "process": process,
        "storage": storage,
        "repo": repo,
        "board": board,
        "alerts": alerts,
        "limitations": [
            "read-only sample; it measures what the daemon and SCM publish at one instant",
            "a rate needs two samples: the first run only establishes the baseline",
            "evidence level E4 (system integration on this host); it is not a release gate",
        ],
    }

    if snapshot_path is not None and not args.no_write:
        write_snapshot(snapshot_path, snapshot)

    print(f"CENSUS {label}  {snapshot['checked_at']}  exit={code}")
    print(f"  head {repo.get('head', '?')[:12]}  source {(repo.get('source_commit') or '?')[:12]}"
          f"  dirty {len(repo.get('dirty_paths') or [])}  truth_ok {repo.get('truth_verify_ok')}")
    print(
        "  services "
        + " ".join(f"{name}={state}" for name, state in services.items())
    )
    print(
        f"  daemon state={snapshot['daemon']['state']} health={snapshot['daemon']['health_state']}"
        f" uptime={snapshot['daemon']['uptime_hours']}h pid={snapshot['daemon']['pid']}"
        f" rss={process.get('rss_mb')}MB"
    )
    print(
        f"  queue depth={snapshot['queue']['depth']}/{snapshot['queue']['queue_size']}"
        f" peak={snapshot['queue']['depth_peak']}"
        f" pushed={snapshot['queue']['pushed_total']}"
    )
    if ledger:
        print("  ledger (spent/budget, rate/h, eta_h, projected):")
        for row in ledger:
            print(
                f"    {row['name']:<26} {row['value']}/{row['budget']}  "
                f"rate={row['rate_per_hour']}  eta={row['eta_hours']}  "
                f"proj={row['projected_at_horizon']}"
            )
    if attribution.get("by_source"):
        print(
            "  attribution "
            + ", ".join(f"{k}={v}" for k, v in attribution["by_source"].items())
            + f" (unattributed {attribution.get('unattributed')})"
        )
    if alerts:
        print("  alerts:")
        for alert in alerts:
            print(f"    [{alert['severity']}] {alert['code']} {alert['subject']}: "
                  f"{alert['message']}")
    else:
        print("  alerts: none")
    if snapshot_path is not None and not args.no_write:
        print(f"  snapshot {snapshot_path}")
    return code


if __name__ == "__main__":
    sys.exit(main())
