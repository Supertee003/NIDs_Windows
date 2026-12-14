"""Per-host long-term behavioral profiles (Feature 2: Network Behavioral
Analytics — the Lead's recommendation, additive Tier-2 layer).

Complements brain/multivariate_anomaly.py (real-time 4-metric vectors) with
the LONG-TERM view: a per-host profile of connection behavior accumulated
across observations, scored for deviation. Signatures stay the fast path;
this layer answers "is THIS host behaving like ITSELF last week?".

Design discipline (same as the rest of brain/):
- Pure stdlib, no host effects, observation-only (SEAM-STATUS marker below).
- Online profile: EMA over per-window aggregates (connection count, distinct
  destination count, DNS query rate, ICMP ratio, port-spread) — bounded
  memory per host, warmup-gated, fail-closed (None until warm).
- Deviation score: normalized relative error vs the profile mean, capped —
  an honest, explainable number, not a magic ML verdict.
"""
from __future__ import annotations

# SEAM-STATUS: not wired to the production entrypoint

import math
from dataclasses import dataclass, field

FEATURES = ("conn_count", "dest_spread", "dns_rate", "icmp_ratio", "port_spread")
FEATURE_DIMS = len(FEATURES)
MIN_SAMPLES = 6  # warmup: ~6 observation windows before scoring
EMA_ALPHA = 0.2
DEVIATION_ALERT = 3.0  # relative-error threshold (3x baseline = 200% off)


@dataclass
class HostProfile:
    """EMA baseline of one host's per-window behavioral features."""

    n: int = 0
    mean: list[float] = field(default_factory=lambda: [0.0] * FEATURE_DIMS)

    def observe(self, features: dict[str, float]) -> None:
        vec = self._vec(features)
        if self.n == 0:
            self.mean = list(vec)
            self.n = 1
            return
        self.n += 1
        for i, v in enumerate(vec):
            self.mean[i] += EMA_ALPHA * (v - self.mean[i])

    def deviation(self, features: dict[str, float]) -> float | None:
        """Relative-error score of one window vs this host's baseline.

        None until warm (fail-closed). Score = mean over features of
        |value - baseline| / (baseline + eps), capped at 10 for reportability.
        """
        if self.n < MIN_SAMPLES:
            return None
        vec = self._vec(features)
        total = 0.0
        for i, v in enumerate(vec):
            base = abs(self.mean[i])
            total += abs(v - self.mean[i]) / (base if base > 1e-9 else 1.0)
        return min(total / FEATURE_DIMS, 10.0)

    @staticmethod
    def _vec(features: dict[str, float]) -> list[float]:
        missing = [k for k in FEATURES if k not in features]
        if missing:
            raise ValueError(f"missing features: {missing}")
        return [float(features[k]) for k in FEATURES]


class BehavioralAnalyzer:
    """Profiles every host seen; score(host, window) flags deviation."""

    def __init__(self) -> None:
        self.hosts: dict[bytes, HostProfile] = {}

    def observe(self, host_ip: bytes, window: dict[str, float]) -> None:
        if len(host_ip) not in (4, 16):
            raise ValueError("host_ip must be 4 or 16 bytes")
        self.hosts.setdefault(host_ip, HostProfile()).observe(window)

    def score(self, host_ip: bytes, window: dict[str, float]) -> float | None:
        g = self.hosts.get(host_ip)
        if g is None:
            return None
        dev = g.deviation(window)
        if dev is None:
            return None
        return dev if dev > DEVIATION_ALERT else None

    def host_count(self) -> int:
        return len(self.hosts)
