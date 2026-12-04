#!/usr/bin/env python3
"""Registry-driven census of every moving part, with a ledger, forecast and panel.

Why this exists (CENSUS-001 / CENSUS-002)
-----------------------------------------
Every failure this project has paid for was found late, not found wrong:

  * a soak ended with `queue_dropped_total` past its budget while nothing was
    watching the rate, so the window was already lost hours before the gate ran,
  * `queue.stats` carried `by_source` attribution that no gate ever reconciled
    against `dropped_total`, so a drop with no source attached would have read
    exactly like a drop with a source,
  * the answer to "how much of anything do we have?" lived in a different
    command per subsystem (SCM, pipe, psutil, git, docs/gates) and nobody ran
    all of them on the same clock.

What is watched is **not compiled in**. The checks live in a registry file the
operator can edit — enable, disable, retune a budget, add a service, add a
counter, add a path to watch — and this tool follows the file. Defaults live in
`DEFAULT_REGISTRY` so a fresh host still has a working panel with no setup.

    python tools/system_census.py --init-registry     # write the file to edit
    python tools/system_census.py                     # run what the file says
    python tools/system_census.py --html              # + render the panel

Real time:

    python tools/system_census.py --watch --interval 15 --html --since ... \
        --window-hours 24

Watch mode rewrites the snapshot and the panel every interval and the panel
reloads itself, so the numbers move without a listening socket on the host.

Surfaces:
  * `--json PATH`  machine snapshot (default: admin-evidence/census/census-<ts>.json)
  * `--html PATH`  one self-contained HTML panel built from the snapshot and the
                   snapshots already in the directory (no server, no external
                   assets, so it opens offline and adds nothing to the host)
  * `--registry PATH`  the file that decides what is checked (default:
                       admin-evidence/census/registry.json, falling back to the
                       built-in defaults)

Everything is read-only: `sc query`, the Windows-ACL control pipe (read
commands only), psutil, file/git reads. It performs no host effect and never
restarts, reconfigures or writes inside a service directory, so it is safe to
run inside a soak window.

Exit codes:
    0  OK        every enabled check passed
    1  WARN      no failure yet, but a budget is trending into failure
    3  CRITICAL  a failure is happening now, or the sample/registry is unusable
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS = pathlib.Path(__file__).resolve().parent
SNAPSHOT_DIR = ROOT / "admin-evidence" / "census"
REGISTRY_PATH = SNAPSHOT_DIR / "registry.json"

INSTALL_DIR = pathlib.Path(r"C:\Program Files\AEGIS NIDS")

# Counter names whose growth means rows were lost. Kept as a tuple so the
# default registry below (and tests) can refer to one place.
LOSS_COUNTERS = (
    "queue_dropped_total",
    "nose_frames_rejected",
    "nose_frames_dropped",
    "nose_pipe_errors",
    "minifilter_ring_dropped",
    "minifilter_pipeline_dropped",
)
SHED_COUNTERS = ("shed_overload", "source_quota_shed")

KINDS = (
    "attribution",
    "counter",
    "daemon",
    "disk",
    "process",
    "queue_depth",
    "queue_peak",
    "ram",
    "service",
    "storage",
    "truth",
    "uptime",
)
SEVERITIES = ("info", "warn", "critical")


# ── the registry (what is checked, and how) ───────────────────────────────


def default_registry() -> dict:
    """The built-in panel: every check this product needs on this host."""
    checks: list[dict] = [
        {
            "id": "attribution",
            "kind": "attribution",
            "severity": "critical",
            "max_unattributed": 0,
            "note": "queue.dropped_total must be fully explained by by_source rows",
        },
        {
            "id": "daemon",
            "kind": "daemon",
            "severity": "critical",
            "note": "reachable, not DEGRADED",
        },
        {
            "id": "uptime",
            "kind": "uptime",
            "severity": "critical",
            "note": "daemon uptime must cover the window it is being scored on (needs --since)",
        },
        {
            "id": "services",
            "kind": "service",
            "severity": "critical",
            "expect": [
                "AegisNids",
                "AegisAggregator",
                "AegisWfp",
                "AegisMinifilter",
            ],
        },
        {
            "id": "queue_peak",
            "kind": "queue_peak",
            "severity": "warn",
            "warn_ratio": 0.85,
            "critical_ratio": 0.98,
            "note": "depth_peak / queue_size",
        },
        {
            "id": "queue_depth",
            "kind": "queue_depth",
            "severity": "warn",
            "warn_ratio": 0.25,
            "note": "depth now / queue_size",
        },
        {
            "id": "process",
            "kind": "process",
            "severity": "warn",
            "rss_growth_ratio": 0.20,
            "rss_growth_mb": 128,
        },
        {"id": "disk", "kind": "disk", "severity": "critical", "warn_gb": 5.0, "critical_gb": 1.0},
        {"id": "ram", "kind": "ram", "severity": "warn", "warn_ratio": 0.10},
        {"id": "truth", "kind": "truth", "severity": "warn"},
        {
            "id": "storage",
            "kind": "storage",
            "severity": "warn",
            "watch": [
                {"path": "logs", "warn_mb": 4096, "critical_mb": 20480},
                {"path": "admin-evidence", "warn_mb": 16384, "critical_mb": 65536},
            ],
        },
    ]
    for name in LOSS_COUNTERS:
        checks.append(
            {
                "id": name,
                "kind": "counter",
                "source": "data_integrity",
                "budget": 3500,
                "warn_ratio": 0.70,
                "severity": "critical",
            }
        )
    for name in SHED_COUNTERS:
        checks.append(
            {
                "id": name,
                "kind": "counter",
                "source": "queue",
                "budget": 20000,
                "warn_ratio": 0.70,
                "severity": "critical",
            }
        )
    return {
        "version": 1,
        "name": "AEGIS NIDS census registry",
        "note": (
            "Edit this file to change what the census watches. enabled=false skips a "
            "check without deleting it; budget/warn_ratio retune one counter; add a "
            "check to the checks list to watch something new. Unknown kinds are "
            "refused rather than silently ignored, and a check that cannot read its "
            "subject is CRITICAL, never a pass."
        ),
        "defaults": {"loss_budget": 3500, "shed_budget": 20000, "horizon_hours": 24.0},
        "checks": checks,
    }


def validate_registry(data) -> tuple[dict | None, list[str]]:
    """Normalise a registry or say exactly what is wrong with it.

    Fail-closed on purpose: a typo in a kind name must not silently stop a
    check from running, because "the check no longer runs" and "the check
    passes" look identical in a panel.
    """
    problems: list[str] = []
    if not isinstance(data, dict):
        return None, ["registry must be a JSON object"]
    if data.get("version") != 1:
        problems.append(f"registry version must be 1, got {data.get('version')!r}")
    if not isinstance(data.get("name"), str) or not data.get("name"):
        problems.append("registry name must be a non-empty string")
    checks = data.get("checks")
    if not isinstance(checks, list) or not checks:
        problems.append("registry checks must be a non-empty list")
        checks = []
    defaults = data.get("defaults") or {}
    if not isinstance(defaults, dict):
        problems.append("registry defaults must be an object")
        defaults = {}

    seen: set[str] = set()
    normalised: list[dict] = []
    for index, check in enumerate(checks):
        where = f"checks[{index}]"
        if not isinstance(check, dict):
            problems.append(f"{where} must be an object")
            continue
        ident = check.get("id")
        if not isinstance(ident, str) or not ident:
            problems.append(f"{where}.id must be a non-empty string")
            continue
        where = f"{where} ({ident})"
        if ident in seen:
            problems.append(f"{where}: duplicate id")
            continue
        seen.add(ident)
        kind = check.get("kind")
        if kind not in KINDS:
            problems.append(
                f"{where}: unknown kind {kind!r}; valid kinds are {', '.join(KINDS)}"
            )
            continue
        severity = check.get("severity", "warn")
        if severity not in SEVERITIES:
            problems.append(
                f"{where}: severity must be one of {', '.join(SEVERITIES)}, got {severity!r}"
            )
        enabled = check.get("enabled", True)
        if not isinstance(enabled, bool):
            problems.append(f"{where}: enabled must be true or false")
        entry = dict(check)
        entry["severity"] = severity
        entry["enabled"] = bool(enabled)
        if kind == "counter":
            source = entry.get("source", "data_integrity")
            if source not in ("data_integrity", "queue"):
                problems.append(
                    f"{where}: counter source must be data_integrity or queue, got {source!r}"
                )
            entry["source"] = source
            budget = entry.get("budget")
            if not isinstance(budget, int) or isinstance(budget, bool) or budget < 0:
                problems.append(f"{where}: counter budget must be an integer >= 0")
        if kind == "service":
            expect = entry.get("expect")
            if not isinstance(expect, list) or not expect or not all(
                isinstance(name, str) and name for name in expect
            ):
                problems.append(f"{where}: service expect must be a non-empty list of names")
        if kind == "storage":
            watch = entry.get("watch")
            if not isinstance(watch, list) or not watch:
                problems.append(f"{where}: storage watch must be a non-empty list")
            else:
                for item in watch:
                    if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                        problems.append(f"{where}: every storage watch item needs a path")
        normalised.append(entry)

    if problems:
        return None, problems
    out = dict(data)
    out["checks"] = normalised
    out["defaults"] = defaults
    return out, []


def load_registry(path: pathlib.Path | None) -> tuple[dict | None, list[str], str]:
    """Read the operator's registry, else fall back to the built-in one."""
    path = path or REGISTRY_PATH
    if not path.exists():
        registry, problems = validate_registry(default_registry())
        return registry, problems, f"built-in defaults ({path} not found)"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, [f"registry {path} is unreadable: {exc}"], str(path)
    registry, problems = validate_registry(data)
    return registry, problems, str(path)


def write_registry(path: pathlib.Path, registry: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(registry, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def counter_checks(registry: dict) -> list[dict]:
    return [
        check
        for check in registry["checks"]
        if check["kind"] == "counter" and check.get("enabled", True)
    ]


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


def service_states(names) -> dict[str, str]:
    states: dict[str, str] = {}
    for name in names:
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


def service_start_modes(names) -> dict[str, str]:
    """START_TYPE per service: a demand-start daemon is the boot model."""
    modes: dict[str, str] = {}
    for name in names:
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


def boot_task(task_name: str = "AegisBootSequence") -> dict:
    out = _run(["schtasks.exe", "/query", "/tn", task_name, "/fo", "LIST", "/v"])
    if "ERROR" in out or "cannot find" in out.lower():
        return {"present": False, "state": "MISSING", "name": task_name}
    state, last_result = "UNKNOWN", "UNKNOWN"
    for line in out.splitlines():
        fields = line.split()
        if not fields:
            continue
        head = fields[0].lower()
        if head.startswith(("status", "สถานะ")):
            state = " ".join(fields[1:]) or "UNKNOWN"
        if "result" in head or "ผลลัพธ์" in head:
            last_result = " ".join(fields[1:]) or "UNKNOWN"
    return {
        "present": True,
        "state": state,
        "last_result": last_result,
        "name": task_name,
    }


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


def storage_facts(paths, max_files: int = 20000) -> list[dict]:
    """File count and bytes per watched path, bounded so a huge dir cannot hang."""
    rows: list[dict] = []
    for raw in paths:
        root = pathlib.Path(raw)
        if not root.is_absolute():
            root = ROOT / root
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
    """Every numeric counter the daemon publishes, by name. Missing stays absent.

    Generic on purpose: the registry decides which names matter, so a counter
    this tool has never heard of can be watched without a code change.
    """
    out: dict = {}
    blocks = [
        (health or {}).get("data_integrity") or {},
        (health or {}).get("data_plane") or {},
        (health or {}).get("counters") or {},
        queue or {},
    ]
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for name, value in block.items():
            if _num(value) is not None:
                out[name] = _num(value)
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


def burst_series(history: list[dict] | None, counter: str) -> list[tuple[dt.datetime, float]]:
    """Per-sample growth of one counter: [(at, delta)] from the recorded samples.

    A drop counter does not move like a clock: it sits flat and then jumps by
    thousands in one interval. A mean rate hides that, so the forecast is built
    from the deltas themselves — how big the largest jump was, and how much
    headroom is left to absorb another one.
    """
    series: list[tuple[dt.datetime, float]] = []
    previous_value = None
    for snapshot in history or []:
        value = (snapshot.get("counters") or {}).get(counter)
        raw_at = snapshot.get("checked_at")
        if _num(value) is None or not isinstance(raw_at, str):
            continue
        try:
            at = dt.datetime.fromisoformat(raw_at)
        except ValueError:
            continue
        if previous_value is not None:
            series.append((at, float(value) - float(previous_value)))
        previous_value = float(value)
    return series


def _forecast_text(
    current,
    budget,
    headroom,
    rate_recent,
    eta,
    remaining_h,
    max_burst,
    ratio,
) -> tuple[str, str]:
    if _num(current) is None or _num(budget) is None:
        return "UNKNOWN", "counter or budget unreadable; there is nothing to project"
    if headroom is not None and headroom < 0:
        return (
            "FAILED",
            f"already over budget by {abs(headroom)}; the window is lost whatever happens next",
        )
    if remaining_h is None:
        return (
            "UNKNOWN",
            f"no --since, so the window end is unknown; headroom {headroom} at "
            f"{rate_recent if rate_recent is not None else 0}/h",
        )
    if isinstance(rate_recent, (int, float)) and rate_recent > 0:
        if eta is not None and eta <= remaining_h:
            return (
                "FAIL_EXPECTED",
                f"at {rate_recent}/h the {headroom} headroom runs out in {eta} h, "
                f"before the window ends in {remaining_h} h",
            )
        return (
            "PASS_EXPECTED",
            f"at {rate_recent}/h the {headroom} headroom lasts {eta} h, past the "
            f"{remaining_h} h left",
        )
    if max_burst > 0:
        if ratio is not None and ratio < 1:
            return (
                "FRAGILE",
                f"flat at 0/h right now, but one more burst the size of the largest "
                f"seen ({max_burst:g}) would exceed the budget by "
                f"{max_burst - headroom:g}; headroom is only {ratio}x a burst",
            )
        return (
            "PASS_EXPECTED",
            f"flat at 0/h; one more burst the size of the largest seen ({max_burst:g}) "
            f"still fits in the {headroom} headroom ({ratio}×)",
        )
    return (
        "PASS_EXPECTED",
        f"no drop recorded in the samples on disk; {headroom} headroom untouched",
    )


def forecast(
    counter: str,
    *,
    current,
    budget,
    history: list[dict] | None,
    now: dt.datetime,
    window_end: dt.datetime | None,
    recent_hours: float = 1.0,
    baseline=None,
) -> dict:
    """Will this counter still fit in its budget when the window closes?

    Answers with the pieces a person can check: the burst sizes actually
    observed, the rate over the last hour, the eta at that rate, and how many
    of the largest observed bursts would still fit.
    """
    series = burst_series(history, counter)
    bursts = [delta for _, delta in series if delta > 0]
    max_burst = max(bursts) if bursts else 0.0
    # The sample files only start when the census starts, so the drop that
    # happened before the first sample is invisible to them. The window
    # baseline closes that gap: current - baseline is everything this window
    # has lost, and that is the size a repeat burst would be.
    window_drop = None
    if _num(current) is not None and _num(baseline) is not None:
        window_drop = max(0.0, float(current) - float(baseline))
    burst_reference = max([max_burst, window_drop or 0.0])
    cutoff = now - dt.timedelta(hours=recent_hours)
    recent = sum(delta for at, delta in series if at >= cutoff and delta > 0)
    rate_recent = round(recent / recent_hours, 3) if recent_hours > 0 else None
    remaining_h = None
    if isinstance(window_end, dt.datetime):
        remaining_h = round(max(0.0, (window_end - now).total_seconds() / 3600), 2)
    headroom = None
    if _num(current) is not None and _num(budget) is not None:
        headroom = budget - current
    eta = None
    if isinstance(headroom, (int, float)) and isinstance(rate_recent, (int, float)):
        if rate_recent > 0:
            eta = round(headroom / rate_recent, 2)
    projected = None
    if (
        isinstance(current, (int, float))
        and isinstance(rate_recent, (int, float))
        and remaining_h is not None
    ):
        projected = round(current + rate_recent * remaining_h, 1)
    ratio = None
    if isinstance(headroom, (int, float)) and burst_reference > 0:
        ratio = round(headroom / burst_reference, 2)
    expectation, text = _forecast_text(
        current,
        budget,
        headroom,
        rate_recent,
        eta,
        remaining_h,
        burst_reference,
        ratio,
    )
    last_burst_at = None
    for at, delta in reversed(series):
        if delta > 0:
            last_burst_at = at.isoformat(timespec="seconds")
            break
    return {
        "counter": counter,
        "current": current,
        "budget": budget,
        "headroom": headroom,
        "remaining_hours": remaining_h,
        "window_end": window_end.isoformat(timespec="seconds") if window_end else None,
        "rate_recent_per_hour": rate_recent,
        "recent_hours": recent_hours,
        "eta_hours": eta,
        "projected_at_window_end": projected,
        "burst_count": len(bursts),
        "max_burst": max_burst,
        "baseline": baseline,
        "window_drop": window_drop,
        "burst_reference": burst_reference,
        "last_burst_at": last_burst_at,
        "headroom_in_bursts": ratio,
        "expectation": expectation,
        "text": text,
        "samples": len(series),
    }


def _alert(severity: str, code: str, subject: str, message: str) -> dict:
    return {
        "severity": severity,
        "code": code,
        "subject": subject,
        "message": message,
    }


class _Ctx:
    """Everything a check may read; no check reaches the host on its own."""

    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)
        self.ledger: list[dict] = []


def _check_counter(check: dict, ctx: _Ctx) -> list[dict]:
    alerts: list[dict] = []
    name = check["id"]
    value = ctx.counters.get(name)
    severity = check.get("severity", "critical")
    if value is None:
        return [
            _alert(
                "critical",
                "COUNTER_UNAVAILABLE",
                name,
                f"{name} is missing or non-numeric in the live payload; "
                "an unread counter is not evidence of zero loss",
            )
        ]
    previous_value = (ctx.previous_counters or {}).get(name)
    if _num(previous_value) is not None and float(value) < float(previous_value):
        alerts.append(
            _alert(
                "critical",
                "COUNTER_REGRESSION",
                name,
                f"{name} went backwards ({value} < {previous_value}): the "
                "process restarted, so every delta in this window is meaningless",
            )
        )
    rate = ctx.rates.get(name)
    budget = check.get("budget")
    entry = project(name, value, budget, rate, ctx.horizon_h)
    entry["severity"] = severity
    ctx.ledger.append(entry)
    warn_ratio = check.get("warn_ratio", 0.70)
    if isinstance(budget, (int, float)) and budget >= 0:
        if value > budget:
            alerts.append(
                _alert(
                    severity,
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
            and budget > 0
            and projected > budget
            and value <= budget
        ):
            alerts.append(
                _alert(
                    "warn",
                    "BUDGET_FORECAST",
                    name,
                    f"{name} projects to {projected} in {ctx.horizon_h}h (budget {budget})",
                )
            )
    return alerts


def _check_attribution(check: dict, ctx: _Ctx) -> list[dict]:
    limit = check.get("max_unattributed", 0)
    attribution = ctx.attribution or {}
    if not attribution.get("ok"):
        unattributed = attribution.get("unattributed")
        detail = attribution.get("reason") or "attribution failed"
        if unattributed is not None:
            detail += (
                f": dropped_total={ctx.counters.get('dropped_total')} but by_source "
                f"explains {attribution.get('attributed')} "
                f"(unattributed {unattributed})"
            )
        return [
            _alert(
                check.get("severity", "critical"),
                "ATTRIBUTION_GAP",
                "queue.dropped_total",
                detail,
            )
        ]
    if isinstance(limit, (int, float)) and (attribution.get("unattributed") or 0) > limit:
        return [
            _alert(
                check.get("severity", "critical"),
                "ATTRIBUTION_GAP",
                "queue.dropped_total",
                f"unattributed drops {(attribution.get('unattributed'))} exceed the "
                f"allowed {limit}",
            )
        ]
    return []


def _check_daemon(check: dict, ctx: _Ctx) -> list[dict]:
    health = ctx.health or {}
    if "error" in health:
        return [
            _alert(
                check.get("severity", "critical"),
                "DAEMON_UNREACHABLE",
                "health",
                str(health["error"]),
            )
        ]
    if health.get("degraded") is True or str(health.get("state", "")).upper() == (
        "DEGRADED"
    ):
        return [
            _alert(
                check.get("severity", "critical"),
                "DAEMON_DEGRADED",
                "health",
                f"daemon reports DEGRADED (state={health.get('state')}, "
                f"runtime_state={health.get('runtime_state')})",
            )
        ]
    return []


def _check_uptime(check: dict, ctx: _Ctx) -> list[dict]:
    if ctx.elapsed_h is None or ctx.uptime_h is None:
        return []
    if ctx.uptime_h + 0.05 < ctx.elapsed_h:
        return [
            _alert(
                check.get("severity", "critical"),
                "DAEMON_RESTART",
                "uptime",
                f"daemon uptime {ctx.uptime_h:.2f}h is shorter than the "
                f"{ctx.elapsed_h:.2f}h window (the process restarted inside it)",
            )
        ]
    return []


def _check_service(check: dict, ctx: _Ctx) -> list[dict]:
    alerts = []
    for name in check.get("expect") or []:
        state = (ctx.services or {}).get(name, "MISSING")
        if state != "RUNNING":
            alerts.append(
                _alert(
                    check.get("severity", "critical"),
                    "SERVICE_NOT_RUNNING",
                    name,
                    f"{name} is {state}",
                )
            )
    return alerts


def _check_queue_peak(check: dict, ctx: _Ctx) -> list[dict]:
    size = ctx.counters.get("queue_size")
    peak = ctx.counters.get("depth_peak")
    if _num(size) is None or _num(peak) is None or size <= 0:
        return []
    fill = peak / size
    critical_ratio = check.get("critical_ratio", 0.98)
    warn_ratio = check.get("warn_ratio", 0.85)
    if fill >= critical_ratio:
        return [
            _alert(
                "critical",
                "QUEUE_HEADROOM",
                "depth_peak",
                f"queue peak {peak}/{size} ({fill:.0%}) left no headroom",
            )
        ]
    if fill >= warn_ratio:
        return [
            _alert(
                check.get("severity", "warn"),
                "QUEUE_HEADROOM",
                "depth_peak",
                f"queue peak {peak}/{size} ({fill:.0%}) is close to the size where "
                "the backlog starts shedding",
            )
        ]
    return []


def _check_queue_depth(check: dict, ctx: _Ctx) -> list[dict]:
    size = ctx.counters.get("queue_size")
    depth = ctx.counters.get("depth")
    warn_ratio = check.get("warn_ratio", 0.25)
    if _num(size) is None or _num(depth) is None or size <= 0:
        return []
    if depth / size >= warn_ratio:
        return [
            _alert(
                check.get("severity", "warn"),
                "QUEUE_BACKLOG",
                "depth",
                f"queue depth {depth}/{size} right now ({depth / size:.0%})",
            )
        ]
    return []


def _check_process(check: dict, ctx: _Ctx) -> list[dict]:
    process = ctx.process or {}
    if not process.get("available"):
        return [
            _alert(
                check.get("severity", "warn"),
                "PROCESS_UNREADABLE",
                "aegis",
                str(process.get("reason") or "process footprint unavailable"),
            )
        ]
    previous_rss = (ctx.previous_counters or {}).get("_rss_mb")
    rss = process.get("rss_mb")
    if (
        isinstance(previous_rss, (int, float))
        and isinstance(rss, (int, float))
        and previous_rss > 0
    ):
        growth = rss / previous_rss - 1.0
        ratio = check.get("rss_growth_ratio", 0.20)
        delta_mb = check.get("rss_growth_mb", 128)
        if growth > ratio and rss - previous_rss > delta_mb:
            return [
                _alert(
                    check.get("severity", "warn"),
                    "PROCESS_RSS_GROWTH",
                    "aegis",
                    f"RSS {previous_rss} MB -> {rss} MB ({growth:+.0%}) since the "
                    "previous sample; a leak projects to exhaustion",
                )
            ]
    return []


def _check_disk(check: dict, ctx: _Ctx) -> list[dict]:
    alerts = []
    warn_gb = check.get("warn_gb", 5.0)
    critical_gb = check.get("critical_gb", 1.0)
    severity = check.get("severity", "critical")
    for volume in (ctx.host or {}).get("volumes") or []:
        free = volume.get("free_gb")
        if not isinstance(free, (int, float)):
            continue
        mount = volume.get("mount", "?")
        if free < critical_gb:
            alerts.append(_alert("critical", "DISK_LOW", mount, f"{free} GiB free"))
        elif free < warn_gb:
            alerts.append(_alert("warn", "DISK_LOW", mount, f"{free} GiB free"))
    return alerts if alerts else []


def _check_ram(check: dict, ctx: _Ctx) -> list[dict]:
    host = ctx.host or {}
    available = host.get("ram_available_gb")
    total = host.get("ram_total_gb")
    if not isinstance(available, (int, float)) or not isinstance(total, (int, float)):
        return []
    if total <= 0:
        return []
    ratio = check.get("warn_ratio", 0.10)
    if available / total < ratio:
        return [
            _alert(
                check.get("severity", "warn"),
                "RAM_LOW",
                "host",
                f"{available} GiB of {total} GiB available",
            )
        ]
    return []


def _check_truth(check: dict, ctx: _Ctx) -> list[dict]:
    if (ctx.repo or {}).get("truth_verify_ok") is False:
        return [
            _alert(
                check.get("severity", "warn"),
                "TRUTH_STALE",
                "truth",
                f"tools/truth.py verify exited {(ctx.repo or {}).get('truth_verify_exit')}",
            )
        ]
    return []


def _check_storage(check: dict, ctx: _Ctx) -> list[dict]:
    alerts = []
    seen = {}
    for row in ctx.storage or []:
        if isinstance(row.get("path"), str):
            seen[str(pathlib.Path(row["path"]))] = row
    for item in check.get("watch") or []:
        wanted = pathlib.Path(item["path"])
        wanted = wanted if wanted.is_absolute() else ROOT / wanted
        row = seen.get(str(wanted))
        if row is None or not row.get("exists", True):
            continue
        mb = row.get("mb")
        if not isinstance(mb, (int, float)):
            continue
        critical_mb = item.get("critical_mb")
        warn_mb = item.get("warn_mb")
        if isinstance(critical_mb, (int, float)) and mb >= critical_mb:
            alerts.append(
                _alert("critical", "STORAGE_LARGE", item["path"], f"{mb} MB")
            )
        elif isinstance(warn_mb, (int, float)) and mb >= warn_mb:
            alerts.append(
                _alert(check.get("severity", "warn"), "STORAGE_LARGE", item["path"], f"{mb} MB")
            )
    return alerts


_CHECKS = {
    "attribution": _check_attribution,
    "counter": _check_counter,
    "daemon": _check_daemon,
    "disk": _check_disk,
    "process": _check_process,
    "queue_depth": _check_queue_depth,
    "queue_peak": _check_queue_peak,
    "ram": _check_ram,
    "service": _check_service,
    "storage": _check_storage,
    "truth": _check_truth,
    "uptime": _check_uptime,
}


def evaluate(
    *,
    registry: dict,
    counters: dict,
    services: dict,
    health: dict,
    queue: dict,
    attribution: dict,
    host: dict,
    process: dict,
    repo: dict,
    storage: list | None = None,
    previous_counters: dict | None = None,
    horizon_h: float = 24.0,
    elapsed_h: float | None = None,
    uptime_h: float | None = None,
    now: dt.datetime | None = None,
    budget_overrides: dict | None = None,
) -> tuple[list[dict], list[dict]]:
    """Run every enabled registry check. Pure, so every rule is testable."""
    now = now or dt.datetime.now()
    rates: dict[str, float | None] = {}
    if previous_counters:
        previous_at = previous_counters.get("_checked_at")
        previous_dt = (
            dt.datetime.fromisoformat(previous_at) if previous_at else None
        )
        for check in counter_checks(registry):
            rates[check["id"]] = growth_rate_per_hour(
                counters.get(check["id"]),
                previous_counters.get(check["id"]),
                now,
                previous_dt,
            )
    overrides = budget_overrides or {}
    checks: list[dict] = []
    for check in registry["checks"]:
        if not check.get("enabled", True):
            continue
        if check["kind"] == "counter" and check["id"] in overrides:
            check = dict(check)
            check["budget"] = overrides[check["id"]]
        checks.append(check)

    ctx = _Ctx(
        registry=registry,
        counters=counters,
        services=services,
        health=health,
        queue=queue,
        attribution=attribution,
        host=host,
        process=process,
        repo=repo,
        storage=storage or [],
        previous_counters=previous_counters,
        horizon_h=horizon_h,
        elapsed_h=elapsed_h,
        uptime_h=uptime_h,
        rates=rates,
    )
    alerts: list[dict] = []
    for check in checks:
        handler = _CHECKS.get(check["kind"])
        if handler is None:  # validate_registry refuses this, kept as a belt
            alerts.append(
                _alert(
                    "critical",
                    "CHECK_UNKNOWN_KIND",
                    check.get("id", "?"),
                    f"no handler for kind {check.get('kind')!r}",
                )
            )
            continue
        alerts.extend(handler(check, ctx))
    return alerts, ctx.ledger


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


def load_history(directory: pathlib.Path, limit: int = 240) -> list[dict]:
    """The newest readable snapshots, oldest first, for the trend.

    Selecting by mtime before reading keeps a watch loop cheap: after hours at
    a 15 s interval there are thousands of files, and globbing plus reading all
    of them every cycle would grow without bound.
    """
    rows: list[dict] = []
    if not directory.exists():
        return rows
    paths = sorted(
        directory.glob("census-*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )[: max(1, limit)]
    for path in reversed(paths):
        try:
            rows.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    rows.sort(key=lambda row: str(row.get("checked_at") or ""))
    return rows


def write_snapshot(path: pathlib.Path, snapshot: dict) -> None:
    """Write one snapshot as newline-terminated UTF-8 (never CRLF)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


# ── the panel ─────────────────────────────────────────────────────────────

_CSS = """
:root{--bg:#0f1216;--panel:#171c22;--line:#232b34;--ink:#e6edf3;--dim:#8b97a5;
--ok:#3fb950;--warn:#d29922;--bad:#f85149;--accent:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",
"Noto Sans Thai",system-ui,sans-serif}
header{padding:20px 28px;border-bottom:1px solid var(--line);display:flex;
gap:18px;align-items:baseline;flex-wrap:wrap}
h1{font-size:18px;margin:0;font-weight:600}
.badge{padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;
letter-spacing:.04em}
.OK{background:rgba(63,185,80,.16);color:var(--ok);border:1px solid var(--ok)}
.WARN{background:rgba(210,153,34,.16);color:var(--warn);border:1px solid var(--warn)}
.CRITICAL{background:rgba(248,81,73,.16);color:var(--bad);border:1px solid var(--bad)}
.meta{color:var(--dim);font-size:12px}
main{padding:22px 28px 60px;max-width:1500px}
section{margin:0 0 26px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--dim);
margin:0 0 10px;font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .k{color:var(--dim);font-size:12px}
.card .v{font-size:22px;font-weight:600;margin:4px 0 2px}
.card .s{color:var(--dim);font-size:12px}
.bar{height:6px;border-radius:4px;background:#0a0d11;overflow:hidden;margin-top:8px}
.bar>i{display:block;height:100%;background:var(--accent)}
.bar.warn>i{background:var(--warn)}
.bar.bad>i{background:var(--bad)}
table{width:100%;border-collapse:collapse;background:var(--panel);
border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);
font-size:13px;vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;
letter-spacing:.05em}
tr:last-child td{border-bottom:none}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.chip{padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700}
.chip.warn{background:rgba(210,153,34,.16);color:var(--warn)}
.chip.critical{background:rgba(248,81,73,.16);color:var(--bad)}
.chip.info{background:rgba(88,166,255,.16);color:var(--accent)}
.chip.OK{background:rgba(63,185,80,.16);color:var(--ok)}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.muted{color:var(--dim)}
.spark{display:block;width:100%;height:44px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
footer{color:var(--dim);font-size:12px;border-top:1px solid var(--line);
padding:16px 28px}
"""


def _esc(value) -> str:
    return html.escape("" if value is None else str(value))


def _bar(used_ratio, severity_hint: str) -> str:
    if not isinstance(used_ratio, (int, float)):
        return '<div class="bar"><i style="width:0%"></i></div>'
    pct = max(0.0, min(1.0, float(used_ratio))) * 100
    klass = "bar"
    if pct >= 100:
        klass = "bar bad"
    elif pct >= 70:
        klass = "bar warn"
    return f'<div class="{klass}"><i style="width:{pct:.1f}%"></i></div>'


def _spark(history: list[dict], counter: str) -> str:
    points: list[float] = []
    for row in history:
        value = (row.get("counters") or {}).get(counter)
        if isinstance(value, (int, float)):
            points.append(float(value))
    if len(points) < 2:
        return '<span class="muted">trend needs two samples</span>'
    low, high = min(points), max(points)
    span = high - low or 1.0
    width, height = 320.0, 44.0
    step = width / (len(points) - 1)
    coords = " ".join(
        f"{i * step:.1f},{height - ((value - low) / span) * (height - 6) - 3:.1f}"
        for i, value in enumerate(points)
    )
    return (
        f'<svg class="spark" viewBox="0 0 {width:.0f} {height:.0f}" '
        f'preserveAspectRatio="none" role="img" aria-label="{_esc(counter)} trend">'
        f'<polyline fill="none" stroke="#58a6ff" stroke-width="1.6" '
        f'points="{coords}"/></svg>'
        f'<span class="muted">{len(points)} samples, min {low:g} / max {high:g}</span>'
    )


def render_html(
    snapshot: dict, history: list[dict] | None = None, refresh_seconds: float = 0.0
) -> str:
    """One self-contained page: no server, no external assets, opens offline.

    `refresh_seconds` adds a meta refresh so a watcher that rewrites this file
    keeps the page current without a listening socket on the host.
    """
    history = history or []
    label = snapshot.get("verdict", "?")
    repo = snapshot.get("repo") or {}
    daemon = snapshot.get("daemon") or {}
    queue = snapshot.get("queue") or {}
    host = snapshot.get("host") or {}
    process = snapshot.get("process") or {}
    board = snapshot.get("board") or {}
    release = board.get("release") or {}
    alerts = snapshot.get("alerts") or []
    ledger = snapshot.get("ledger") or []
    registry = snapshot.get("registry") or {}
    counters = snapshot.get("counters") or {}

    cards = []
    for row in ledger:
        used = row.get("used_ratio")
        note = []
        if row.get("rate_per_hour") is not None:
            note.append(f"{row['rate_per_hour']}/h")
        if row.get("eta_hours") is not None:
            note.append(f"eta {row['eta_hours']}h")
        if row.get("projected_at_horizon") is not None:
            note.append(f"proj {row['projected_at_horizon']}")
        used_text = f"{used:.0%}" if isinstance(used, (int, float)) else "no budget"
        cards.append(
            '<div class="card">'
            f'<div class="k">{_esc(row.get("name"))}</div>'
            f'<div class="v">{_esc(row.get("value"))}'
            f'<span class="muted mono"> / {_esc(row.get("budget"))}</span></div>'
            f'<div class="s">{_esc(used_text)} · {_esc(" · ".join(note))}</div>'
            f"{_bar(used, str(row.get('severity', '')))}"
            "</div>"
        )
    cards.append(
        '<div class="card">'
        '<div class="k">queue depth / peak / size</div>'
        f'<div class="v">{_esc(queue.get("depth"))}'
        f'<span class="muted mono"> / {_esc(queue.get("depth_peak"))}'
        f' / {_esc(queue.get("queue_size"))}</span></div>'
        f'<div class="s">pushed {_esc(queue.get("pushed_total"))}</div>'
        f'{_bar((queue.get("depth_peak") or 0) / queue.get("queue_size") if isinstance(queue.get("queue_size"), (int, float)) and queue.get("queue_size") else None, "")}'
        "</div>"
    )
    cards.append(
        '<div class="card">'
        '<div class="k">daemon</div>'
        f'<div class="v">{_esc(daemon.get("state"))}'
        f'<span class="muted mono"> uptime {_esc(daemon.get("uptime_hours"))}h</span></div>'
        f'<div class="s">health {_esc(daemon.get("health_state"))} · pid '
        f'{_esc(daemon.get("pid"))} · rss {_esc(process.get("rss_mb"))} MB · '
        f'threads {_esc(process.get("threads"))}</div>'
        "</div>"
    )
    free = ", ".join(
        f'{volume.get("mount")} {volume.get("free_gb")} GiB'
        for volume in host.get("volumes") or []
    )
    cards.append(
        '<div class="card">'
        '<div class="k">host</div>'
        f'<div class="v">{_esc(host.get("ram_available_gb"))}'
        f'<span class="muted mono"> / {_esc(host.get("ram_total_gb"))} GiB RAM free</span></div>'
        f'<div class="s">{_esc(free)}</div>'
        "</div>"
    )

    alert_rows = "".join(
        f'<tr><td><span class="chip {_esc(a.get("severity"))}">'
        f'{_esc(a.get("severity"))}</span></td>'
        f'<td class="mono">{_esc(a.get("code"))}</td>'
        f'<td class="mono">{_esc(a.get("subject"))}</td>'
        f'<td>{_esc(a.get("message"))}</td></tr>'
        for a in alerts
    ) or '<tr><td colspan="4" class="muted">no alert</td></tr>'

    ledger_rows = "".join(
        f'<tr><td class="mono">{_esc(r.get("name"))}</td>'
        f'<td class="num">{_esc(r.get("value"))}</td>'
        f'<td class="num">{_esc(r.get("budget"))}</td>'
        f'<td class="num">{_esc(r.get("headroom"))}</td>'
        f'<td class="num">{_esc(r.get("rate_per_hour"))}</td>'
        f'<td class="num">{_esc(r.get("eta_hours"))}</td>'
        f'<td>{_bar(r.get("used_ratio"), "")}</td></tr>'
        for r in ledger
    ) or '<tr><td colspan="7" class="muted">no counter check enabled</td></tr>'

    service_rows = "".join(
        f'<tr><td class="mono">{_esc(name)}</td>'
        f'<td><span class="chip {"OK" if state == "RUNNING" else "critical"}">'
        f'{_esc(state)}</span></td>'
        f'<td class="mono">{_esc((snapshot.get("start_modes") or {}).get(name))}</td></tr>'
        for name, state in (snapshot.get("services") or {}).items()
    )
    sources = queue.get("by_source") or []
    source_rows = "".join(
        f'<tr><td class="mono">{_esc(row.get("name"))}</td>'
        f'<td class="num">{_esc(row.get("pushed"))}</td>'
        f'<td class="num">{_esc(row.get("dropped"))}</td></tr>'
        for row in sources
        if isinstance(row, dict)
    ) or '<tr><td colspan="3" class="muted">no by_source rows</td></tr>'

    storage_rows = "".join(
        f'<tr><td class="mono">{_esc(row.get("path"))}</td>'
        f'<td class="num">{_esc(row.get("files"))}</td>'
        f'<td class="num">{_esc(row.get("mb"))}</td></tr>'
        for row in snapshot.get("storage") or []
    ) or '<tr><td colspan="3" class="muted">nothing watched</td></tr>'

    check_rows = "".join(
        f'<tr><td class="mono">{_esc(check.get("id"))}</td>'
        f'<td class="mono">{_esc(check.get("kind"))}</td>'
        f'<td><span class="chip {"OK" if check.get("enabled", True) else "warn"}">'
        f'{"on" if check.get("enabled", True) else "off"}</span></td>'
        f'<td class="mono">{_esc(check.get("budget", check.get("expect", "")))}</td>'
        f'<td class="muted">{_esc(check.get("note", ""))}</td></tr>'
        for check in registry.get("checks") or []
    )

    trend = "".join(
        f'<div class="card"><div class="k mono">{_esc(row.get("name"))}</div>'
        f"{_spark(history, str(row.get('name')))}</div>"
        for row in ledger
    )

    forecasts = snapshot.get("forecast") or {}
    primary = forecasts.get("queue_dropped_total") or (
        next(iter(forecasts.values())) if forecasts else None
    )
    refresh_meta = (
        f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">'
        if refresh_seconds and refresh_seconds > 0
        else ""
    )
    forecast_html = ""
    if primary:
        tone = {
            "PASS_EXPECTED": "OK",
            "FRAGILE": "WARN",
            "UNKNOWN": "WARN",
        }.get(str(primary.get("expectation")), "CRITICAL")
        forecast_html = (
            '<section><h2>Forecast — will it still fit when the window closes?</h2>'
            '<div class="cards">'
            f'<div class="card"><div class="k">expectation</div>'
            f'<div class="v"><span class="chip {tone}">{_esc(primary.get("expectation"))}</span></div>'
            f'<div class="s">{_esc(primary.get("text"))}</div></div>'
            f'<div class="card"><div class="k">remaining window</div>'
            f'<div class="v">{_esc(primary.get("remaining_hours"))}'
            f'<span class="muted mono"> h</span></div>'
            f'<div class="s">ends {_esc(primary.get("window_end"))}</div></div>'
            f'<div class="card"><div class="k">headroom</div>'
            f'<div class="v">{_esc(primary.get("headroom"))}</div>'
            f'<div class="s">{_esc(primary.get("headroom_in_bursts"))}× the largest '
            f'burst seen in this window ({_esc(primary.get("burst_reference"))}; '
            f'{_esc(primary.get("burst_count"))} sampled)</div></div>'
            f'<div class="card"><div class="k">rate, last hour</div>'
            f'<div class="v">{_esc(primary.get("rate_recent_per_hour"))}'
            f'<span class="muted mono"> /h</span></div>'
            f'<div class="s">eta {_esc(primary.get("eta_hours"))} h · '
            f'projected {_esc(primary.get("projected_at_window_end"))}</div></div>'
            '</div></section>'
        )

    return f"""<!doctype html>
<html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{refresh_meta}
<title>AEGIS census — {_esc(snapshot.get("checked_at"))}</title>
<style>{_CSS}</style></head>
<body>
<header>
  <h1>AEGIS NIDS — census</h1>
  <span class="badge {_esc(label)}">{_esc(label)}</span>
  <span class="meta">sampled {_esc(snapshot.get("checked_at"))} · window
  {_esc(snapshot.get("elapsed_hours"))}h of {_esc(snapshot.get("horizon_hours"))}h ·
  exit {_esc(snapshot.get("exit_code"))}</span>
  <span class="meta mono">HEAD {_esc((repo.get("head") or "")[:12])} ·
  source {_esc((repo.get("source_commit") or "")[:12])} ·
  dirty {_esc(len(repo.get("dirty_paths") or []))} ·
  truth {"ok" if repo.get("truth_verify_ok") else "STALE"}</span>
  <span class="meta">board: {"shippable" if release.get("shippable") else "not shippable"}
  · open {_esc(", ".join(release.get("open") or []) or "none")} ·
  evidence {_esc(board.get("evidence_entries"))}</span>
</header>
<main>
<section><h2>Budgets</h2><div class="cards">{"".join(cards)}</div></section>
{forecast_html}
<section><h2>Alerts ({len(alerts)})</h2>
<table><thead><tr><th>severity</th><th>code</th><th>subject</th><th>detail</th></tr></thead>
<tbody>{alert_rows}</tbody></table></section>
<section><h2>Counter ledger</h2>
<table><thead><tr><th>counter</th><th class="num">value</th><th class="num">budget</th>
<th class="num">headroom</th><th class="num">rate/h</th><th class="num">eta h</th>
<th>spent</th></tr></thead><tbody>{ledger_rows}</tbody></table></section>
<section class="grid2">
  <div><h2>Services</h2><table><thead><tr><th>service</th><th>state</th>
  <th>start</th></tr></thead><tbody>{service_rows}</tbody></table></div>
  <div><h2>Drops by source</h2><table><thead><tr><th>source</th>
  <th class="num">pushed</th><th class="num">dropped</th></tr></thead>
  <tbody>{source_rows}</tbody></table></div>
</section>
<section><h2>Trend</h2><div class="cards">{trend}</div></section>
<section class="grid2">
  <div><h2>Storage</h2><table><thead><tr><th>path</th><th class="num">files</th>
  <th class="num">MB</th></tr></thead><tbody>{storage_rows}</tbody></table></div>
  <div><h2>Registry</h2><table><thead><tr><th>check</th><th>kind</th><th>state</th>
  <th>budget</th><th>note</th></tr></thead><tbody>{check_rows}</tbody></table>
  <p class="muted">Loaded from <span class="mono">{_esc(registry.get("source"))}</span>.
  Edit that file to enable, disable, retune or add a check.</p></div>
</section>
</main>
<footer>{" ".join(_esc(item) for item in snapshot.get("limitations") or [])}</footer>
</body></html>
"""


# ── main ──────────────────────────────────────────────────────────────────


def _parse_budgets(overrides: list[str]) -> dict:
    budgets: dict = {}
    for item in overrides:
        if "=" not in item:
            raise SystemExit(f"--budget expects name=value, got {item!r}")
        name, _, raw = item.partition("=")
        try:
            budgets[name.strip()] = int(raw)
        except ValueError:
            raise SystemExit(f"--budget value must be an integer, got {raw!r}") from None
    return budgets


def _cycle(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", type=pathlib.Path, default=None, help="snapshot path")
    parser.add_argument("--no-write", action="store_true", help="survey without writing")
    parser.add_argument(
        "--registry",
        type=pathlib.Path,
        default=None,
        help=f"registry file to follow (default {REGISTRY_PATH})",
    )
    parser.add_argument(
        "--init-registry",
        nargs="?",
        const=str(REGISTRY_PATH),
        default=None,
        metavar="PATH",
        help="write the default registry so it can be edited, then exit",
    )
    parser.add_argument(
        "--html",
        nargs="?",
        const="dashboard",
        default=None,
        metavar="PATH",
        help="also render the panel ('dashboard' = <snapshot dir>/dashboard.html)",
    )
    parser.add_argument(
        "--budget",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="override one counter budget from the registry (repeatable)",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="window start (ISO-8601 local) to check for a restart inside it",
    )
    parser.add_argument("--horizon-hours", type=float, default=None)
    parser.add_argument(
        "--window-hours",
        type=float,
        default=None,
        help="length of the window being scored, for the forecast (default: horizon)",
    )
    parser.add_argument(
        "--refresh-seconds",
        type=float,
        default=0.0,
        help="reload the panel every N seconds (watch mode sets this)",
    )
    parser.add_argument(
        "--baseline",
        type=pathlib.Path,
        default=None,
        help=(
            "window-start counter snapshot (same shape as the soak baseline); the "
            "forecast then knows what this window already lost before the census started"
        ),
    )
    parser.add_argument("--previous", type=pathlib.Path, default=None)
    args = parser.parse_args(argv)

    if args.init_registry:
        target = pathlib.Path(args.init_registry)
        if target.exists():
            print(f"registry already exists, not overwriting: {target}")
            return 0
        registry, problems = validate_registry(default_registry())
        if problems:
            print("built-in registry is invalid: " + "; ".join(problems), file=sys.stderr)
            return 3
        write_registry(target, registry)
        print(f"wrote {target} ({len(registry['checks'])} checks)")
        return 0

    registry, problems, registry_source = load_registry(args.registry)
    if problems or registry is None:
        print("registry is not usable:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        print(
            "Fix the file, or run --init-registry to start from the defaults.",
            file=sys.stderr,
        )
        return 3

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
    service_checks = [
        check
        for check in registry["checks"]
        if check["kind"] == "service" and check.get("enabled", True)
    ]
    names: list[str] = []
    for check in service_checks:
        for name in check.get("expect") or []:
            if name not in names:
                names.append(name)
    services = service_states(names)
    start_modes = service_start_modes(names)
    host = host_facts()
    process = process_facts((health or {}).get("pid"))
    repo = repo_facts()
    board = board_facts()

    watch_paths: list[str] = []
    for check in registry["checks"]:
        if check["kind"] == "storage" and check.get("enabled", True):
            for item in check.get("watch") or []:
                if item.get("path") not in watch_paths:
                    watch_paths.append(item["path"])
    storage = storage_facts(watch_paths)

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

    horizon_h = args.horizon_hours
    if horizon_h is None:
        horizon_h = (registry.get("defaults") or {}).get("horizon_hours", 24.0)

    alerts, ledger = evaluate(
        registry=registry,
        counters=counters,
        services=services,
        health=health,
        queue=queue,
        attribution=attribution,
        host=host,
        process=process,
        repo=repo,
        storage=storage,
        previous_counters=previous,
        horizon_h=float(horizon_h),
        elapsed_h=elapsed_h,
        uptime_h=uptime_h,
        now=now,
        budget_overrides=_parse_budgets(args.budget),
    )
    label, code = verdict(alerts)

    window_h = args.window_hours if args.window_hours is not None else float(horizon_h)
    window_end = None
    if args.since:
        try:
            window_end = dt.datetime.fromisoformat(args.since) + dt.timedelta(
                hours=window_h
            )
        except ValueError:
            window_end = None
    history = load_history(SNAPSHOT_DIR)
    overrides = _parse_budgets(args.budget)
    baseline_values: dict = {}
    if args.baseline is not None:
        try:
            baseline_doc = json.loads(args.baseline.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"baseline unreadable: {exc}", file=sys.stderr)
            return 3
        baseline_values.update(baseline_doc.get("data_integrity") or {})
        for key in ("shed_overload", "source_quota_shed", "dropped_total"):
            if key in baseline_doc:
                baseline_values[key] = baseline_doc[key]
    forecasts = {
        check["id"]: forecast(
            check["id"],
            current=counters.get(check["id"]),
            budget=overrides.get(check["id"], check.get("budget")),
            history=history,
            now=now,
            window_end=window_end,
            baseline=baseline_values.get(check["id"]),
        )
        for check in counter_checks(registry)
    }

    snapshot = {
        "tool": "system_census",
        "schema": 2,
        "checked_at": now.isoformat(timespec="seconds"),
        "verdict": label,
        "exit_code": code,
        "since": args.since,
        "elapsed_hours": round(elapsed_h, 2) if elapsed_h is not None else None,
        "horizon_hours": float(horizon_h),
        "previous_snapshot": str(previous_path) if previous_path else None,
        "registry": {
            "source": registry_source,
            "name": registry.get("name"),
            "checks": registry["checks"],
            "defaults": registry.get("defaults") or {},
        },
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
            "metrics": metrics,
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
        "forecast": forecasts,
        "window_hours": window_h,
        "window_end": window_end.isoformat(timespec="seconds") if window_end else None,
        "refresh_seconds": args.refresh_seconds,
        "limitations": [
            "read-only sample; it measures what the daemon and SCM publish at one instant",
            "a rate needs two samples: the first run only establishes the baseline",
            "checks and thresholds come from the registry file, not from this code",
            "E4-class host observation; it is not a release gate",
        ],
    }

    if snapshot_path is not None and not args.no_write:
        write_snapshot(snapshot_path, snapshot)
    html_path = None
    if args.html:
        directory = (snapshot_path.parent if snapshot_path else SNAPSHOT_DIR)
        html_path = (
            directory / "dashboard.html"
            if args.html == "dashboard"
            else pathlib.Path(args.html)
        )
        history = load_history(directory)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(
            render_html(snapshot, history, refresh_seconds=args.refresh_seconds),
            encoding="utf-8",
            newline="\n",
        )

    print(f"CENSUS {label}  {snapshot['checked_at']}  exit={code}")
    print(
        f"  head {repo.get('head', '?')[:12]}  source "
        f"{(repo.get('source_commit') or '?')[:12]}"
        f"  dirty {len(repo.get('dirty_paths') or [])}  truth_ok {repo.get('truth_verify_ok')}"
    )
    print(f"  registry {registry_source} ({len(registry['checks'])} checks)")
    print(
        "  services " + " ".join(f"{name}={state}" for name, state in services.items())
    )
    print(
        f"  daemon state={snapshot['daemon']['state']} "
        f"health={snapshot['daemon']['health_state']}"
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
                f"    {row['name']:<28} {row['value']}/{row['budget']}  "
                f"rate={row['rate_per_hour']}  eta={row['eta_hours']}  "
                f"proj={row['projected_at_horizon']}"
            )
    primary = forecasts.get("queue_dropped_total") or (
        next(iter(forecasts.values())) if forecasts else None
    )
    if primary:
        print(
            f"  forecast [{primary['expectation']}] {primary['text']}"
        )
        print(
            f"    headroom {primary['headroom']} (as {primary['headroom_in_bursts']}x the "
            f"largest burst {primary['burst_reference']:g}), rate "
            f"{primary['rate_recent_per_hour']}/h, "
            f"remaining {primary['remaining_hours']}h of the window, "
            f"projected {primary['projected_at_window_end']}"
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
            print(
                f"    [{alert['severity']}] {alert['code']} {alert['subject']}: "
                f"{alert['message']}"
            )
    else:
        print("  alerts: none")
    if snapshot_path is not None and not args.no_write:
        print(f"  snapshot {snapshot_path}")
    if html_path is not None:
        print(f"  panel {html_path}")
    return code


def _split_watch_args(argv: list[str]) -> tuple[bool, float, list[str]]:
    """Pull --watch/--interval out, leaving everything else for the cycle."""
    watch = False
    interval = 15.0
    rest: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--watch":
            watch = True
        elif token == "--interval":
            if index + 1 >= len(argv):
                raise SystemExit("--interval expects seconds")
            try:
                interval = float(argv[index + 1])
            except ValueError:
                raise SystemExit("--interval expects seconds as a number") from None
            index += 1
        elif token.startswith("--interval="):
            try:
                interval = float(token.split("=", 1)[1])
            except ValueError:
                raise SystemExit("--interval expects seconds as a number") from None
        else:
            rest.append(token)
        index += 1
    if interval <= 0:
        raise SystemExit("--interval must be greater than 0")
    return watch, interval, rest


def main(argv: list[str] | None = None) -> int:
    """One sample, or a refresh loop with --watch.

    Watch mode does not open a socket: it rewrites the snapshot and the panel,
    and the panel reloads itself, so a live view costs no listening port on the
    host. The exit code is the last cycle's verdict.
    """
    raw = list(sys.argv[1:] if argv is None else argv)
    watch, interval, rest = _split_watch_args(raw)
    if not watch:
        return _cycle(rest)
    cycle = 0
    code = 0
    try:
        while True:
            cycle += 1
            try:
                code = _cycle(rest + ["--refresh-seconds", str(interval)])
            except SystemExit:
                raise
            except Exception as exc:  # noqa: BLE001 - a bad cycle must not kill the loop
                print(f"cycle {cycle} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
                code = 3
            print(
                f"-- cycle {cycle} {dt.datetime.now().isoformat(timespec='seconds')}"
                f" exit={code}; next in {interval:g}s (Ctrl+C to stop)",
                flush=True,
            )
            time.sleep(interval)
    except KeyboardInterrupt:
        print("-- watch stopped")
    return code


if __name__ == "__main__":
    sys.exit(main())
