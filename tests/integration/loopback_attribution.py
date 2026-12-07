"""Shared loopback-capture attribution helpers for the E6 host_live tests.

The control counters (`metrics`, `forensics.list`) cannot attribute a record to
a specific stimulus: ambient host traffic moves every one of them (the
2026-11-14 run measured +52 ambient anomalies in a quiet window). These
helpers make the claim attributable instead:

1. drive a SYN burst from a dedicated loopback source address (127.0.0.2),
2. read the append-only core NDJSON log from a byte offset,
3. require the R9006 rule row to name that exact source IP *and* one of the
   ephemeral source ports owned by the test sockets, and
4. run a below-threshold control from a second source (127.0.0.3) that must
   produce no such row.

This is detection-only evidence: no host effect, no WFP mutation, no wire
change. It also asserts the canonical ingress counter advanced, so the proof
covers Nose -> pipe -> Zig queue -> R9006 -> core log, not just the log tail.
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CTL = ROOT / "tools" / "aegisctl.py"

R9006 = "1745456278"          # FNV-1a("R9006"), the L4 SYN-scan rule id
POSITIVE_SRC = "127.0.0.2"
NEGATIVE_SRC = "127.0.0.3"
LOOPBACK_DST = "127.0.0.1"

LOOPBACK_IFACE = r"\Device\NPF_Loopback"
LOOPBACK_BIND_HINT = (
    'the sensor could not be bound to the loopback adapter; this proof needs an '
    'elevated suite (sensor bind is a privileged verb): '
    'aegisctl sensor bind "\\Device\\NPF_Loopback"'
)

POSITIVE_PORTS = 40           # > rate_threshold 20 (distinct_dst_ports)
NEGATIVE_PORTS = 10           # < rate_threshold 20
RATE_WINDOW_SECONDS = 11.0    # rate_window_ms 10000 + margin between phases
SETTLE_SECONDS = 4.0


def ctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CTL), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=ROOT, timeout=120,
    )


def ctl_json(*args: str) -> dict:
    proc = ctl(*args)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-1500:]
    return json.loads(proc.stdout[proc.stdout.find("{"):])


def event_log_path() -> Path:
    """Same resolution order as `lab_attack_window.py` / `aegisctl.py events`.

    AEGIS-SOAK-LOOP A moved the daemon's writers to the absolute data root
    (`<AEGIS_DATA_ROOT>/logs`, default D:\\AEGIS\\logs). This helper still
    listed only System32 and the repo, so it tailed a stale file and the E6
    attribution tests failed with "0 new log rows" while the burst was in fact
    captured, recorded and scored. The data root is now the first candidate; an
    explicit AEGIS_EVENT_LOG stays authoritative.
    """
    override = os.environ.get("AEGIS_EVENT_LOG")
    if override:
        return Path(override)
    data_root = Path(os.environ.get("AEGIS_DATA_ROOT") or r"D:\AEGIS")
    candidates = [
        data_root / "logs" / "aegis_core.ndjson",
        Path(r"C:\Windows\System32\logs\aegis_core.ndjson"),
        ROOT / "logs" / "aegis_core.ndjson",
    ]
    best, best_m = None, -1.0
    for path in candidates:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if mtime > best_m:
            best, best_m = path, mtime
    return best if best is not None else candidates[-1]


def sensor_bound_to_loopback() -> bool:
    """True when the live sensor is pinned to the Npcap loopback adapter."""
    try:
        health = ctl_json("health", "--json")
    except Exception:
        return False
    data_plane = (health.get("health") if isinstance(health, dict) else None) or health
    data_plane = (data_plane.get("data_plane") if isinstance(data_plane, dict) else None) or {}
    return bool(data_plane.get("nose_interface_loopback"))


@contextlib.contextmanager
def loopback_binding(_attempts: int = 60, _interval: float = 1.5):
    """Put the sensor on the loopback adapter for one test, then restore auto.

    These tests prove the loopback half of the capture path, so skipping when
    the host happens to be on its NIC would leave the half unproven. They bind
    the sensor themselves instead, wait for the supervisor's rebind to take
    effect, run, and hand the host back in `auto` mode. Binding is a privileged
    control verb: when the suite is not elevated the bind is refused and the
    test fails with the exact reason -- never a silent skip.
    """
    already_bound = sensor_bound_to_loopback()
    if not already_bound:
        proc = ctl("sensor", "bind", LOOPBACK_IFACE, "--json")
        if proc.returncode != 0:
            raise AssertionError(
                f"sensor bind to loopback was refused (rc={proc.returncode}): "
                f"{(proc.stdout + proc.stderr).strip()[-400:]}. {LOOPBACK_BIND_HINT}"
            )
        if not _wait_for_binding(True, _attempts, _interval):
            raise AssertionError(
                "sensor bind was accepted but the sensor never reported the "
                "loopback interface; a claimed postcondition that did not happen"
            )
    # Cover both cases: a binding this fixture made, and one an earlier test
    # left behind. A reported binding is not capture -- an orphaned sensor
    # keeps the stale flag while pushing nothing -- so prove it with a frame
    # from this process before the burst tests run.
    if not _capture_is_live():
        raise AssertionError(
            "the sensor reports the loopback interface but no loopback frame "
            "reached the pipeline (capture_npcap.pushed never advanced)"
        )
    try:
        yield
    finally:
        if not already_bound:
            proc = ctl("sensor", "bind", "auto", "--json")
            if proc.returncode != 0:
                raise AssertionError(
                    "sensor could not be returned to auto after the loopback "
                    f"proof (rc={proc.returncode}): "
                    f"{(proc.stdout + proc.stderr).strip()[-400:]}"
                )
            if not _wait_until_loopback_released(_attempts, _interval):
                raise AssertionError(
                    "sensor still captures the loopback adapter after bind auto"
                )


def _capture_is_live(timeout_s: float = 60.0) -> bool:
    """True once a loopback SYN this process sends shows up in the pipeline."""
    base = npcap_pushed()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.05)
        try:
            sock.connect((LOOPBACK_DST, 1))
        except OSError:
            pass
        finally:
            sock.close()
        time.sleep(0.5)
        if npcap_pushed() > base:
            return True
    return False


def _wait_until_loopback_released(attempts: int, interval: float) -> bool:
    """True once loopback traffic is no longer reaching the pipeline.

    The health flag alone is not trusted: after a core restart an orphaned
    sensor keeps reporting its old interface, so the proof here is behavioural
    -- a probe this process sends must stop advancing the ingress counter.
    """
    for _ in range(max(1, attempts)):
        if not sensor_bound_to_loopback():
            return True
        before = npcap_pushed()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.05)
        try:
            sock.connect((LOOPBACK_DST, 1))
        except OSError:
            pass
        finally:
            sock.close()
        time.sleep(interval)
        if npcap_pushed() == before:
            return True
    return False


def _wait_for_binding(expect_loopback: bool, attempts: int, interval: float) -> bool:
    for _ in range(max(1, attempts)):
        if sensor_bound_to_loopback() is expect_loopback:
            return True
        time.sleep(interval)
    return False


def log_offset(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def rows_since(path: Path, offset: int) -> list[dict]:
    """Parse complete JSON rows appended after `offset` (trailing partial ignored)."""
    if not path.exists() or path.stat().st_size <= offset:
        return []
    with path.open("rb") as fh:
        fh.seek(offset)
        blob = fh.read()
    blob = blob[: blob.rfind(b"\n") + 1]
    rows: list[dict] = []
    for line in blob.splitlines():
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def scan(src_ip: str, first_port: int, count: int) -> tuple[set[int], list[int]]:
    """SYN burst from a dedicated source address.

    Returns (ephemeral source ports owned by these sockets, destination ports).
    A refused connect still emitted a SYN, so every destination port counts.
    """
    sports: set[int] = set()
    dst_ports: list[int] = []
    # An ephemeral port can be refused transiently (TIME_WAIT, another socket
    # grabbing it), which would leave the burst one socket short and make the
    # attribution set smaller than the destination set. Retry the allocation
    # instead of shipping a short burst.
    attempts = 0
    while len(dst_ports) < count and attempts < count * 25:
        attempts += 1
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.05)
        try:
            sock.bind((src_ip, 0))
            sport = int(sock.getsockname()[1])
            if sport in sports:
                continue
            sports.add(sport)
            port = first_port + len(dst_ports)
            dst_ports.append(port)
            try:
                sock.connect((LOOPBACK_DST, port))
            except OSError:
                pass
        except OSError:
            pass
        finally:
            sock.close()
    return sports, dst_ports


def r9006_hits(rows: list[dict], src_ip: str, sports: set[int]) -> list[dict]:
    """R9006 rows attributable to this exact source IP and test-owned port set."""
    hits: list[dict] = []
    for row in rows:
        if str(row.get("rule")) != R9006 or row.get("src_ip") != src_ip:
            continue
        try:
            sport = int(row.get("src_port") or 0)
        except (TypeError, ValueError):
            continue
        if sport in sports:
            hits.append(row)
    return hits


def npcap_pushed() -> int:
    """Canonical ingress counter: frames handed to the Zig pipeline by Nose."""
    snapshot = ctl_json("queue", "--json")
    for row in snapshot.get("by_source", []):
        if row.get("name") == "capture_npcap":
            return int(row.get("pushed") or 0)
    raise AssertionError("queue snapshot has no capture_npcap source row")
