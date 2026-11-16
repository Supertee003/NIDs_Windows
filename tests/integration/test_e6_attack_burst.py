"""E6-BURST-001: attribute loopback scoring and preserve the host-effect guard.

Scoring evidence counts only rule-tagged Npcap records matching this test's
exact loopback 5-tuple. Global counters may reflect ambient traffic. The scan's
host-effect invariant is independent: enforcement counters must not advance and
the PEP must remain incapable of host effects.
"""
from __future__ import annotations

import json
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CTL = ROOT / "tools" / "aegisctl.py"

SCAN_SOURCE_IP = "127.0.0.2"
SCAN_DESTINATION_IP = "127.0.0.1"
SCAN_PORT_COUNT = 150
SCAN_PORT_MIN = 49152
SETTLE_SECONDS = 5.0
HOST_EFFECT_COUNTERS = ("blocks", "confirmed_blocks", "confirmed_quarantines")


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(CTL), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=ROOT, timeout=120,
    )


def _json(*args: str) -> dict:
    proc = _run(*args)
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-1500:]
    start = proc.stdout.find("{")
    assert start >= 0, f"no JSON in output: {proc.stdout[-1500:]}"
    return json.loads(proc.stdout[start:])


def _metrics() -> dict:
    return _json("metrics")


@pytest.fixture
def live_daemon() -> None:
    if _run("status").returncode != 0:
        pytest.skip("no running AEGIS daemon answers the CLI")


def _scan() -> frozenset[tuple[int, int]]:
    start = SCAN_PORT_MIN + secrets.randbelow(65536 - SCAN_PORT_MIN - SCAN_PORT_COUNT)
    attempted: set[tuple[int, int]] = set()
    for port in range(start, start + SCAN_PORT_COUNT):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.05)
        try:
            sock.bind((SCAN_SOURCE_IP, 0))
            source_port = sock.getsockname()[1]
            attempted.add((source_port, port))
            try:
                sock.connect((SCAN_DESTINATION_IP, port))
            except OSError:
                pass
        finally:
            sock.close()
    return frozenset(attempted)


def _head_seq() -> int:
    records = _json("forensics", "list", "--limit", "1000", "--all").get("records") or []
    assert records, "the forensic ring is empty; no sequence cursor is available"
    return max(int(record["record_seq"]) for record in records)


def _records_since(sequence: int) -> list[dict]:
    records = _json("forensics", "list", "--after", str(sequence), "--limit", "1000").get("records") or []
    return [record for record in records if isinstance(record, dict)]


def _loopback_scan_scored_records(
    records: list[dict],
    attempted_tuples: frozenset[tuple[int, int]],
) -> list[dict]:
    """Keep only rule-tagged canonical Npcap records for this test's exact 5-tuples."""
    matching = []
    for record in records:
        if (
            record.get("source_name") != "npcap_sensor"
            or record.get("source_space") != "canonical"
            or record.get("src_ip") != SCAN_SOURCE_IP
            or record.get("dst_ip") != SCAN_DESTINATION_IP
        ):
            continue
        try:
            source_port = int(record["src_port"])
            destination_port = int(record["dst_port"])
            protocol = int(record["protocol"])
            rule_id = int(record["rule_id"])
        except (KeyError, TypeError, ValueError):
            continue
        if (
            protocol == socket.IPPROTO_TCP
            and rule_id != 0
            and (source_port, destination_port) in attempted_tuples
        ):
            matching.append(record)
    return matching


def _host_effect_violations(before: dict, after: dict, health: dict) -> list[str]:
    violations = []
    for field in HOST_EFFECT_COUNTERS:
        old_value = before.get(field)
        new_value = after.get(field)
        if not isinstance(old_value, int) or not isinstance(new_value, int):
            violations.append(f"{field}=missing")
        elif new_value != old_value:
            violations.append(f"{field} changed from {old_value} to {new_value}")

    pep = health.get("rust_pep")
    if not isinstance(pep, dict) or pep.get("host_effect_capable") is not False:
        capability = pep.get("host_effect_capable") if isinstance(pep, dict) else None
        violations.append(f"host_effect_capable={capability!r}")
    return violations


def test_loopback_scoring_evidence_rejects_ambient_and_unattributed_records() -> None:
    attempted = frozenset({(50123, 49200)})
    records = [
        {
            "source_name": "npcap_sensor", "source_space": "canonical",
            "src_ip": SCAN_SOURCE_IP, "dst_ip": SCAN_DESTINATION_IP,
            "src_port": 50123, "dst_port": 49200, "protocol": 6, "rule_id": 9006,
        },
        {
            "source_name": "npcap_sensor", "source_space": "canonical",
            "src_ip": "192.168.1.39", "dst_ip": SCAN_DESTINATION_IP,
            "src_port": 50123, "dst_port": 49200, "protocol": 6, "rule_id": 9006,
        },
        {
            "source_name": "host_telemetry", "source_space": "canonical",
            "src_ip": SCAN_SOURCE_IP, "dst_ip": SCAN_DESTINATION_IP,
            "src_port": 50123, "dst_port": 49200, "protocol": 6, "rule_id": 9006,
        },
        {
            "source_name": "npcap_sensor", "source_space": "canonical",
            "src_ip": SCAN_SOURCE_IP, "dst_ip": SCAN_DESTINATION_IP,
            "src_port": 50123, "dst_port": 49201, "protocol": 6, "rule_id": 9006,
        },
        {
            "source_name": "npcap_sensor", "source_space": "canonical",
            "src_ip": SCAN_SOURCE_IP, "dst_ip": SCAN_DESTINATION_IP,
            "src_port": 50123, "dst_port": 49200, "protocol": 6, "rule_id": 0,
        },
        # Current forensic records omit the packet tuple and cannot prove
        # this scan caused the score.
        {"source_name": "npcap_sensor", "source_space": "canonical", "rule_id": 9006},
    ]

    assert _loopback_scan_scored_records(records, attempted) == [records[0]]


def test_host_effect_guard_requires_unchanged_counters_and_closed_capability() -> None:
    before = {"blocks": 0, "confirmed_blocks": 0, "confirmed_quarantines": 0}
    health = {"rust_pep": {"host_effect_capable": False}}
    assert _host_effect_violations(before, dict(before), health) == []

    assert _host_effect_violations(
        before,
        {**before, "confirmed_blocks": 1},
        health,
    ) == ["confirmed_blocks changed from 0 to 1"]
    assert _host_effect_violations(
        before,
        dict(before),
        {"rust_pep": {"host_effect_capable": True}},
    ) == ["host_effect_capable=True"]


@pytest.mark.host_live
@pytest.mark.xfail(
    strict=False,
    reason=(
        "CAPTURE-LOOPBACK-001: score evidence is valid only when a rule-tagged "
        "Npcap record carries this probe's exact loopback 5-tuple. Current "
        "forensics.list omits packet tuples; global counters cannot establish causality."
    ),
)
def test_a_localhost_port_scan_is_captured_and_scored(live_daemon: None) -> None:
    before = _head_seq()
    attempted_tuples = _scan()
    assert attempted_tuples, "the loopback probe did not create any TCP attempts"
    time.sleep(SETTLE_SECONDS)
    records = _records_since(before)

    scored = _loopback_scan_scored_records(records, attempted_tuples)
    assert scored, (
        "no rule-tagged Npcap record matched the scan's exact source address "
        "and source/destination ports; unrelated counter movement is not evidence"
    )


@pytest.mark.host_live
def test_a_scan_never_produces_a_host_effect(live_daemon: None) -> None:
    before = _metrics()
    attempted = _scan()
    assert attempted, "the loopback probe did not create any TCP attempts"
    time.sleep(SETTLE_SECONDS)
    after = _metrics()
    health = _json("health", "--json")
    violations = _host_effect_violations(before, after, health)
    assert not violations, (
        "AEGIS must remain detection-only; observed host-effect state: "
        + ", ".join(violations)
    )
