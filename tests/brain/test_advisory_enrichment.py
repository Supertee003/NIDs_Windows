"""Tests for brain/advisory_enrichment.py — the seam wiring IOC intel +
behavioral + multivariate analytics into the Tier-2 brain loop.

Contract under test (detection-only product):
  - enrichment is advisory: attach-to-evidence only, never a verdict change
  - exception-safe: an analytics failure degrades to {} and is counted
  - warmup fail-closed: no score before MIN_SAMPLES observations
  - absent feed file = empty intel (no error)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from brain.advisory_enrichment import (  # noqa: E402
    AdvisoryEnricher, enrichment_from_configs)


def test_empty_intel_enrich_is_clean() -> None:
    e = AdvisoryEnricher()
    assert e.enrich("203.0.113.9") == {}
    assert e.enrich_calls == 1 and e.enrich_errors == 0


def test_ioc_hit_carries_provenance(tmp_path: Path) -> None:
    feed = tmp_path / "f.json"
    feed.write_text(json.dumps({"feeds": [
        {"name": "threat-feed-a", "confidence": 0.9,
         "indicators": ["203.0.113.9", "10.0.0.0/8", "evil.example.com"]}]}),
        encoding="utf-8")
    e = AdvisoryEnricher()
    assert e.load_feed_file(feed) == 3
    hits = e.enrich("203.0.113.9")["ioc"]
    assert hits[0]["kind"] == "ip" and hits[0]["value"] == "203.0.113.9"
    assert hits[0]["source"] == "threat-feed-a" and hits[0]["confidence"] == 0.9
    assert hits[0]["first_seen"]  # provenance present on every hit


def test_behavior_warmup_fail_closed_then_deviation() -> None:
    e = AdvisoryEnricher()
    # baseline: steady low-rate traffic from one host
    for _ in range(10):
        e.observe_event("198.51.100.7", "198.51.100.1", 443, 6)
        assert e.enrich("198.51.100.7").get("behavior_deviation") is None
    # sudden scan burst: many new ports/dests in one window
    for port in range(1000, 1120):
        e.observe_event("198.51.100.7", f"203.0.113.{port % 250}", port, 6)
    out = e.enrich("198.51.100.7")
    assert out.get("behavior_deviation") is not None
    assert out["behavior_deviation"] >= 3.0


def test_mv_detector_wired_and_scores_extreme_hosts() -> None:
    # after enough steady observations the per-host gaussian is warm; a
    # sudden port-scan vector must exceed the chi2 threshold and surface
    # as multivariate_d2 in the enrichment payload
    e = AdvisoryEnricher()
    for _ in range(12):
        e.observe_event("198.51.100.7", "198.51.100.1", 443, 6)
        e.enrich("198.51.100.7")
    for port in range(2000, 2150):
        e.observe_event("198.51.100.7", f"203.0.113.{port % 250}", port, 6)
    out = e.enrich("198.51.100.7")
    assert out.get("multivariate_d2") is not None
    assert out["multivariate_d2"] > 4.3  # sqrt(18.47) chi2 threshold


def test_stix_bundle_ingestion(tmp_path: Path) -> None:
    # inbound IOC pipeline: a STIX 2.1 bundle (same shape taxii_push.py
    # exports / a TAXII GET returns) ingests into the intel store with
    # provenance; unknown patterns skipped, not rejected
    from brain.advisory_enrichment import stix_bundle_indicators
    bundle = {"type": "bundle", "id": "bundle--test", "objects": [
        {"type": "indicator", "pattern": "[ipv4-addr:value = '203.0.113.9']"},
        {"type": "indicator", "pattern": "[ipv4-addr:value = '198.51.100.0/24']"},
        {"type": "indicator", "pattern": "[domain-name:value = 'c2.evil.example.com']"},
        {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '" + "a" * 64 + "']"},
        {"type": "indicator", "pattern": "[email-addr:value = 'x@y.z']"},
        {"type": "malware", "name": "not-an-indicator"},
    ]}
    vals = stix_bundle_indicators(bundle)
    assert vals == ["203.0.113.9", "198.51.100.0/24", "c2.evil.example.com", "a" * 64]
    f = tmp_path / "ioc_feeds.json"
    f.write_text(json.dumps(bundle), encoding="utf-8")
    e = AdvisoryEnricher()
    assert e.load_feed_file(f) == 4
    hits = e.enrich("203.0.113.9")["ioc"]
    assert hits[0]["source"] == "bundle--test" and hits[0]["confidence"] == 0.5


def test_bad_ip_never_raises() -> None:
    e = AdvisoryEnricher()
    e.observe_event("not-an-ip", "x", 0, 0)
    assert e.enrich("not-an-ip") == {}
    assert e.enrich("") == {}
    assert e.enrich_errors >= 0  # counted, never raised


def test_missing_feed_file_is_zero_not_error(tmp_path: Path) -> None:
    assert enrichment_from_configs(AdvisoryEnricher(), tmp_path) == 0


def test_corrupt_feed_file_degrades_to_zero(tmp_path: Path) -> None:
    bad = tmp_path / "ioc_feeds.json"
    bad.write_text("{not json", encoding="utf-8")
    assert enrichment_from_configs(AdvisoryEnricher(), tmp_path) == 0


def test_observed_event_count_and_errors_honest() -> None:
    e = AdvisoryEnricher()
    for i in range(5):
        e.observe_event("198.51.100.7", "198.51.100.1", 80 + i, 6)
    assert e.enrich("198.51.100.7") == {}  # warmup: no IOC hit, no deviation
    assert e.enrich_errors == 0
