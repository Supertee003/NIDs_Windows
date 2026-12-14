"""Advisory enrichment seam — wires IOC intel + behavioral + multivariate
analytics into the Tier-2 brain loop WITHOUT touching detection verdicts.

Contract (detection-only product):
  - enrich() output is ATTACHED to evidence (anomaly log), never substitutes
    for a rule decision and never changes policy/status/severity.
  - every call is exception-safe: an analytics failure degrades to "no
    enrichment" and is counted, never raised into the detection path.
  - all inputs are optional in configs/: absent feed file = empty intel,
    warmup-gated scorers return None until they have baselines.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

try:
    from brain.host_behavior_profile import FEATURES, BehavioralAnalyzer
    from brain.ioc_intel import IocIntel
    from brain.multivariate_anomaly import MultivariateDetector
except ImportError:  # executed as a script from brain/ — flat imports
    from host_behavior_profile import FEATURES, BehavioralAnalyzer
    from ioc_intel import IocIntel
    from multivariate_anomaly import MultivariateDetector

WINDOW_SECONDS = 60.0
MAX_WINDOW_EVENTS = 512

# STIX 2.1 pattern shapes the inbound IOC pipeline understands (the same
# objects tools/taxii_push.py exports on the outbound leg, so a TAXII
# collection pulled to disk round-trips back into the intel store).
_STIX_PATTERNS = (
    (re.compile(r"\[ipv4-addr:value\s*=\s*'([^']+)'\]"), None),
    (re.compile(r"\[ipv6-addr:value\s*=\s*'([^']+)'\]"), None),
    (re.compile(r"\[domain-name:value\s*=\s*'([^']+)'\]"), None),
    (re.compile(r"\[file:hashes\.'SHA-256'\s*=\s*'([a-fA-F0-9]{64})'\]"), None),
)


def stix_bundle_indicators(payload: dict) -> list[str]:
    """Extract indicator values from a STIX 2.1 bundle (or a TAXII
    objects envelope). Unknown object types / patterns are skipped —
    ingestion is additive and never rejects the whole bundle."""
    values: list[str] = []
    for obj in payload.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pat = str(obj.get("pattern", ""))
        for rx, _ in _STIX_PATTERNS:
            m = rx.search(pat)
            if m:
                values.append(m.group(1))
                break
    return values


def _ip_bytes(ip: str) -> bytes | None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return socket.inet_pton(socket.AF_INET6 if a.version == 6 else socket.AF_INET, str(a))


class AdvisoryEnricher:
    """One seam the brain calls per event; per-host rolling feature windows."""

    def __init__(self) -> None:
        self.intel = IocIntel()
        self.behavior = BehavioralAnalyzer()
        self.multivariate = MultivariateDetector()
        self.windows: dict[bytes, deque] = {}
        self.enrich_calls = 0
        self.enrich_errors = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------ config --
    def load_feed_file(self, path: str | Path) -> int:
        """Optional configs/ioc_feeds.json, two accepted shapes:
        {"feeds": [{"name", "indicators", "confidence"}]} — native form;
        {"objects": [...]} — a STIX 2.1 bundle / TAXII objects envelope
        (inbound ingestion; confidence defaults to 0.5, feed name is the
        bundle id). Returns indicator count; raises nothing to the
        caller's detection path (startup caller may log and continue)."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and "objects" in data and "feeds" not in data:
            indicators = stix_bundle_indicators(data)
            name = str(data.get("id", "stix-bundle"))
            return self.intel.add_feed(name, indicators, 0.5)
        added = 0
        for feed in data.get("feeds", []):
            added += self.intel.add_feed(
                str(feed.get("name", "unnamed")),
                [str(x) for x in feed.get("indicators", [])],
                feed.get("confidence"))
        return added

    # ------------------------------------------------------- observation --
    def observe_event(self, src_ip: str, dst_ip: str, dst_port: int,
                      proto: int) -> None:
        """Fold one event into the host's rolling window. Never raises."""
        try:
            key = _ip_bytes(src_ip)
            if key is None:
                return
            now = time.monotonic()
            with self._lock:
                dq = self.windows.setdefault(key, deque(maxlen=MAX_WINDOW_EVENTS))
                dq.append((now, dst_ip, int(dst_port), int(proto)))
        except Exception:
            self.enrich_errors += 1

    def _window_features(self, key: bytes) -> dict[str, float] | None:
        dq = self.windows.get(key)
        if not dq:
            return None
        now = time.monotonic()
        recent = [(t, d, p, pr) for (t, d, p, pr) in dq if now - t <= WINDOW_SECONDS]
        if not recent:
            return None
        conns = len(recent)
        dests = {d for _, d, _, _ in recent}
        ports = {p for _, _, p, _ in recent}
        dns = sum(1 for _, _, p, _ in recent if p == 53)
        icmp = sum(1 for _, _, _, pr in recent if pr == 1)
        return {
            "conn_count": float(conns),
            "dest_spread": float(len(dests)),
            "dns_rate": dns / conns,
            "icmp_ratio": icmp / conns,
            "port_spread": float(len(ports)),
        }

    # ------------------------------------------------------- enrichment --
    def enrich(self, src_ip: str) -> dict[str, Any]:
        """Advisory enrichment for one alert: IOC provenance + behavioral
        deviation + multivariate D². Values may be absent (warmup/no data);
        the alert's verdict fields are never read or written here."""
        out: dict[str, Any] = {}
        try:
            self.enrich_calls += 1
            key = _ip_bytes(src_ip)
            feats = self._window_features(key) if key else None
            if feats is not None:
                dev = self.behavior.score(key, feats)
                if dev is not None:
                    out["behavior_deviation"] = round(dev, 3)
                # Multivariate Mahalanobis over a fixed 4-of-5 projection
                # (the MV model is calibrated for 4 dof; icmp_ratio is the
                # dropped axis — most hosts never send ICMP and it carries
                # the least correlation structure of the five):
                # [conn_count, dest_spread, dns_rate, port_spread]
                mv = self.multivariate.observe(key, [
                    feats["conn_count"], feats["dest_spread"],
                    feats["dns_rate"], feats["port_spread"]])
                if mv is not None:
                    out["multivariate_d2"] = round(mv, 3)
            hits = self.intel.lookup_ip(src_ip) if src_ip else []
            if hits:
                out["ioc"] = [{"kind": h.kind, "value": h.value,
                               "source": h.source, "confidence": h.confidence,
                               "first_seen": h.first_seen} for h in hits]
            if feats is not None:
                self.behavior.observe(key, feats)  # update AFTER scoring
        except Exception:
            self.enrich_errors += 1
        return out


def enrichment_from_configs(enricher: AdvisoryEnricher,
                            configs_dir: str | Path) -> int:
    """Best-effort feed load at startup; missing file = empty intel (0)."""
    p = Path(configs_dir) / "ioc_feeds.json"
    if not p.exists():
        return 0
    try:
        return enricher.load_feed_file(p)
    except (OSError, json.JSONDecodeError, ValueError):
        return 0
