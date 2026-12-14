"""Tests for brain/host_behavior_profile.py (Feature 2 — behavioral analytics)."""
from __future__ import annotations

import pytest

from brain.host_behavior_profile import DEVIATION_ALERT, MIN_SAMPLES, BehavioralAnalyzer


IP = b"\x0a\x00\x00\x50"
BASE = {"conn_count": 50.0, "dest_spread": 8.0, "dns_rate": 12.0,
        "icmp_ratio": 0.01, "port_spread": 3.0}


def _wobble(i: int) -> dict[str, float]:
    return {k: v * (1.0 + ((i % 3) - 1) * 0.1) for k, v in BASE.items()}


def test_refuses_bad_ip() -> None:
    a = BehavioralAnalyzer()
    with pytest.raises(ValueError):
        a.observe(b"\x01\x02\x03", BASE)


def test_refuses_missing_feature() -> None:
    a = BehavioralAnalyzer()
    with pytest.raises(ValueError):
        a.observe(IP, {"conn_count": 1.0})


def test_warmup_fail_closed() -> None:
    a = BehavioralAnalyzer()
    for i in range(MIN_SAMPLES - 1):
        a.observe(IP, _wobble(i))
    assert a.score(IP, _wobble(0)) is None


def test_baseline_stays_quiet() -> None:
    a = BehavioralAnalyzer()
    for i in range(20):
        a.observe(IP, _wobble(i))
    assert a.score(IP, _wobble(1)) is None


def test_beacon_pattern_flags() -> None:
    a = BehavioralAnalyzer()
    for i in range(20):
        a.observe(IP, _wobble(i))
    # Sudden behavioral shift: 20x connections to 40x destinations (scan-like)
    shifted = {"conn_count": 1000.0, "dest_spread": 320.0,
               "dns_rate": 0.0, "icmp_ratio": 0.5, "port_spread": 60.0}
    assert a.score(IP, shifted) is not None


def test_unknown_host_returns_none() -> None:
    a = BehavioralAnalyzer()
    assert a.score(b"\x0a\x00\x00\x99", BASE) is None


def test_multi_host_isolation() -> None:
    a = BehavioralAnalyzer()
    ip2 = b"\x0a\x00\x00\x51"
    for i in range(10):
        a.observe(IP, _wobble(i))
    assert a.score(ip2, BASE) is None  # unprofiled host: no score, no guess
    assert a.host_count() == 1
