"""Tests for brain/multivariate_anomaly.py (XDR-ML-001 slice 3)."""
from __future__ import annotations

import math

import pytest

from brain.multivariate_anomaly import METRIC_DIMS, MIN_SAMPLES, MultivariateDetector, OnlineGaussian


IP = b"\x0a\x00\x00\x01"


def _baseline_vector(rng: int, scale: float = 1.0) -> list[float]:
    """Stable pseudo-baseline: pps/bytes/flows/conns move together."""
    return [
        100.0 + (rng % 7) * scale,
        10_000.0 + (rng % 11) * 100.0 * scale,
        20.0 + (rng % 5) * scale,
        5.0 + (rng % 3) * scale,
    ]


def test_import_hygiene_no_host_effects() -> None:
    import brain.multivariate_anomaly as m

    assert not hasattr(m, "socket") and not hasattr(m, "subprocess")


def test_refuses_wrong_vector_dimension() -> None:
    d = MultivariateDetector()
    with pytest.raises(ValueError):
        d.observe(IP, [1.0, 2.0])


def test_refuses_bad_ip_length() -> None:
    d = MultivariateDetector()
    with pytest.raises(ValueError):
        d.observe(b"\x01\x02\x03", [1, 2, 3, 4])


def test_warmup_returns_none_before_min_samples() -> None:
    d = MultivariateDetector()
    for i in range(MIN_SAMPLES - 1):
        assert d.observe(IP, _baseline_vector(i)) is None
    assert d.entities[IP].n == MIN_SAMPLES - 1


def test_baseline_traffic_stays_quiet() -> None:
    d = MultivariateDetector()
    alerts = 0
    for i in range(64):
        if d.observe(IP, _baseline_vector(i)) is not None:
            alerts += 1
    assert alerts == 0


def test_volume_spike_across_all_metrics_triggers() -> None:
    d = MultivariateDetector()
    for i in range(32):
        d.observe(IP, _baseline_vector(i))
    # All four metrics jump 10x together = genuinely off-baseline vector
    spike = [v * 10.0 for v in _baseline_vector(0)]
    score = d.observe(IP, spike)
    assert score is not None
    assert score > math.sqrt(d.threshold_chi2_4dof)


def test_v6_ip_keys_independently() -> None:
    d = MultivariateDetector()
    ip6 = b"\x20\x01" + b"\x00" * 13 + b"\x01"
    for i in range(MIN_SAMPLES + 4):
        assert d.observe(ip6, _baseline_vector(i)) is None
    assert d.entity_count() == 1
    assert d.entities[ip6].n == MIN_SAMPLES + 4


def test_degenerate_variance_refuses_to_score() -> None:
    g = OnlineGaussian()
    for _ in range(MIN_SAMPLES + 10):
        g.observe([5.0, 5.0, 5.0, 5.0])  # zero variance everywhere
    assert g.mahalanobis_sq([5.0, 5.0, 5.0, 5.0]) is None


def test_welford_mean_matches_batch_mean() -> None:
    g = OnlineGaussian()
    vecs = [_baseline_vector(i) for i in range(50)]
    for v in vecs:
        g.observe(v)
    for k in range(METRIC_DIMS):
        batch_mean = sum(v[k] for v in vecs) / len(vecs)
        assert abs(g.mean[k] - batch_mean) < 1e-9
