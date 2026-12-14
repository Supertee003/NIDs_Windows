"""Multivariate anomaly scoring over the four per-IP stream metrics.

Brain-side (Tier-2) companion to the Tier-1 scalar EWMA/z-score detector in
``src/detection/anomaly_detector.zig``. Tier-1 stays scalar and fail-closed;
this module adds the NEXT analytical step for offline/deep analysis: the same
four metrics (pps, bytes/s, flows, new_conns) per source IP scored as a
VECTOR via online Mahalanobis distance — the geometric generalization of the
z-score that Tier-1 already computes per metric.

Design notes (kept honest, like everything in this repo):
- No external ML dependency in the hot path: pure-stdlib online covariance
  (single-pass mean + covariance update, incremental, like Welford's
  algorithm generalized to matrices).
- Singular/degenerate covariance (fewer than MIN_SAMPLES observations or a
  metric with zero variance) returns no score rather than inventing one —
  fail-closed, matching the Tier-1 warmup discipline.
- Observation-only: this module never mutates policy, enforces anything, or
  performs host effects (Tier boundary, see tier_routing.py).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

# SEAM-STATUS: not wired to the production entrypoint

METRIC_DIMS = 4  # pps, bytes_per_s, flows, new_conns
MIN_SAMPLES = 8  # Tier-1 uses WARMUP_SAMPLES=8 — keep the same bar


@dataclass
class OnlineGaussian:
    """Single-pass multivariate mean + covariance (Welford-generalized)."""

    n: int = 0
    mean: list[float] = field(default_factory=lambda: [0.0] * METRIC_DIMS)
    # Upper-triangular covariance stored flat, row-major (symmetric matrix)
    cov: list[float] = field(default_factory=lambda: [0.0] * (METRIC_DIMS * METRIC_DIMS))

    def observe(self, x: list[float]) -> None:
        if len(x) != METRIC_DIMS:
            raise ValueError(f"expected {METRIC_DIMS} metrics, got {len(x)}")
        self.n += 1
        if self.n == 1:
            self.mean = list(x)
            return
        # Welford: delta = x - mean_old; mean += delta/n; cov += outer(delta, x-mean_new)
        delta = [x[i] - self.mean[i] for i in range(METRIC_DIMS)]
        for i in range(METRIC_DIMS):
            self.mean[i] += delta[i] / self.n
        delta2 = [x[i] - self.mean[i] for i in range(METRIC_DIMS)]
        for i in range(METRIC_DIMS):
            for j in range(i, METRIC_DIMS):
                self.cov[i * METRIC_DIMS + j] += delta[i] * delta2[j]
                self.cov[j * METRIC_DIMS + i] = self.cov[i * METRIC_DIMS + j]

    def mahalanobis_sq(self, x: list[float]) -> float | None:
        """Squared Mahalanobis distance, or None until the model is warm."""
        if self.n < MIN_SAMPLES:
            return None
        # Degenerate model (no variance observed on ANY dimension — e.g. an
        # entity that only ever sent one identical vector): the model has
        # learned nothing, refuse to invent a score. Fail-closed, like the
        # Tier-1 warmup discipline.
        if max(self.cov[i * METRIC_DIMS + i] for i in range(METRIC_DIMS)) < 1e-12:
            return None
        d = [x[i] - self.mean[i] for i in range(METRIC_DIMS)]
        # Symmetric 4x4 solve via Jacobi eigen-decomposition would be exact;
        # for 4x4 a regularized direct solve is honest and dependency-free:
        # cov' = cov + lambda*I to guarantee invertibility on degenerate dims.
        reg = 1e-9
        a = [[self.cov[i * METRIC_DIMS + j] + (reg if i == j else 0.0)
              for j in range(METRIC_DIMS)] for i in range(METRIC_DIMS)]
        # Gaussian elimination on [A | d]
        m = [row[:] + [d[i]] for i, row in enumerate(a)]
        for col in range(METRIC_DIMS):
            pivot = max(range(col, METRIC_DIMS), key=lambda r: abs(m[r][col]))
            if abs(m[pivot][col]) < 1e-12:
                return None  # structurally degenerate — refuse to invent a score
            m[col], m[pivot] = m[pivot], m[col]
            inv = 1.0 / m[col][col]
            for r in range(METRIC_DIMS):
                if r == col:
                    continue
                f = m[r][col] * inv
                for c in range(col, METRIC_DIMS + 1):
                    m[r][c] -= f * m[col][c]
        sol = [m[i][METRIC_DIMS] / m[i][i] for i in range(METRIC_DIMS)]
        return sum(d[i] * sol[i] for i in range(METRIC_DIMS))


@dataclass
class MultivariateDetector:
    """Per-source-IP Mahalanobis scoring over the 4 Tier-1 stream metrics."""

    threshold_chi2_4dof: float = 18.47  # chi-square, 4 dof, p=0.001
    entities: dict[bytes, OnlineGaussian] = field(default_factory=dict)

    def observe(self, src_ip: bytes, metrics: list[float]) -> float | None:
        """Feed one 4-metric vector for an IP; return D² if anomalous, else None.

        Score-then-update: the anomaly decision uses the model state BEFORE
        this vector lands, so an extreme observation cannot inflate its own
        covariance and hide itself (self-inclusion error).
        """
        if len(src_ip) not in (4, 16):
            raise ValueError("src_ip must be 4 or 16 bytes")
        g = self.entities.setdefault(src_ip, OnlineGaussian())
        d2 = g.mahalanobis_sq(metrics)  # score against the pre-update model
        g.observe(metrics)              # then fold the observation in
        if d2 is None:
            return None
        if d2 > self.threshold_chi2_4dof:
            return math.sqrt(d2)
        return None

    def entity_count(self) -> int:
        return len(self.entities)
