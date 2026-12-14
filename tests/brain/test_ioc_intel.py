"""Tests for brain/ioc_intel.py (Feature 4 — threat intel with provenance)."""
from __future__ import annotations

import pytest

from brain.ioc_intel import IocIntel


FEED = [
    "# comment line ignored",
    "185.220.101.45",
    "10.66.0.0/24",
    "evil.example.com",
    "e5796d2cea2e6116d8b9dd1a1f4e73a8dc5f2ab8e13b8ecf93cbe88f6e9b4b1c",
    "not a valid indicator !!",
]


def test_add_feed_counts_only_valid() -> None:
    intel = IocIntel()
    n = intel.add_feed("lab", FEED)
    assert n == 4  # comment + invalid excluded


def test_ip_exact_and_cidr_lookup() -> None:
    intel = IocIntel()
    intel.add_feed("lab", FEED)
    hits = intel.lookup_ip("185.220.101.45")
    assert len(hits) == 1 and hits[0].kind == "ip"
    cidr_hits = intel.lookup_ip("10.66.0.99")  # inside /24
    assert len(cidr_hits) == 1 and cidr_hits[0].value == "10.66.0.0/24"
    assert intel.lookup_ip("8.8.8.8") == []


def test_domain_exact_and_suffix() -> None:
    intel = IocIntel()
    intel.add_feed("lab", FEED)
    assert intel.lookup_domain("EVIL.example.com")  # case-insensitive exact
    assert intel.lookup_domain("sub.evil.example.com")  # suffix match
    assert intel.lookup_domain("good.example.org") == []


def test_hash_lookup_case_insensitive() -> None:
    intel = IocIntel()
    intel.add_feed("lab", FEED)
    h = "E5796D2CEA2E6116D8B9DD1A1F4E73A8DC5F2AB8E13B8ECF93CBE88F6E9B4B1C"
    assert intel.lookup_hash(h)


def test_provenance_is_recorded_on_every_hit() -> None:
    intel = IocIntel()
    intel.add_feed("opencti-lab", FEED, confidence=0.9)
    intel.add_feed("unverified-blog", ["1.2.3.4"])  # default 0.3
    hits = intel.lookup_ip("185.220.101.45")
    assert hits[0].provenance() == {
        "source": "opencti-lab", "confidence": 0.9,
        "first_seen": hits[0].first_seen}
    low = intel.lookup_ip("1.2.3.4")
    assert low[0].confidence == 0.3 and low[0].source == "unverified-blog"


def test_enrich_is_read_only_and_fields_tagged() -> None:
    intel = IocIntel()
    intel.add_feed("lab", FEED)
    ev = {"ips": ["185.220.101.45"], "domains": ["evil.example.com"],
          "hashes": ["e5796d2cea2e6116d8b9dd1a1f4e73a8dc5f2ab8e13b8ecf93cbe88f6e9b4b1c"]}
    snapshot = dict(ev)
    out = intel.enrich(ev)
    assert len(out) == 3
    assert {o["field"] for o in out} == {"ip", "domain", "hash"}
    assert all("source" in o for o in out)
    assert ev == snapshot  # input untouched
