"""IOC / Threat-Intel ingestion (Feature 4 — additive, advisory Tier-2).

Loads Indicator-of-Compromise lists (plain text or simple JSON) into
provenance-tagged lookup sets and offers an advisory lookup against the
canonical event fields the pipeline already carries (IP, domain, file hash).
This does NOT create rules, does not touch the Zig engine, and never
enforces: a hit enriches an investigation, with the source recorded on every
entry (the Lead's requirement: "บันทึกแหล่งที่มาของข้อมูล").

Accepted indicators:
  ip-cidr lines:  "1.2.3.4" or "1.2.3.0/24"
  domain lines:   "evil.example.com" (exact or suffix match on ".")
  hash lines:     64-hex / 40-hex / 32-hex

Every entry carries: source (feed name), first_seen (UTC iso), confidence.
A feed named "unverified" defaults to confidence 0.3; named feeds 0.7.
"""
from __future__ import annotations

# SEAM-STATUS: not wired to the production entrypoint

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

HASH_RE = re.compile(r"^[a-fA-F0-9]{32}|^[a-fA-F0-9]{40}|^[a-fA-F0-9]{64}$")


@dataclass
class IocEntry:
    value: str
    source: str
    confidence: float
    first_seen: str
    kind: str = ""  # "ip" | "domain" | "hash" (set on classification)

    def provenance(self) -> dict:
        return {"source": self.source, "confidence": self.confidence,
                "first_seen": self.first_seen}


@dataclass
class IocFeed:
    name: str
    confidence: float = 0.7
    ip_exact: dict[str, IocEntry] = field(default_factory=dict)
    ip_networks: list[tuple[ipaddress._BaseNetwork, IocEntry]] = field(default_factory=list)
    domains: dict[str, IocEntry] = field(default_factory=dict)
    hashes: dict[str, IocEntry] = field(default_factory=dict)

    def add(self, raw: str) -> IocEntry | None:
        v = raw.strip()
        if not v or v.startswith("#"):
            return None
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        entry = IocEntry(value=v, source=self.name,
                         confidence=self.confidence, first_seen=now)
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            net = None
        if net is not None:
            entry.kind = "ip"
            if net.num_addresses == 1:
                self.ip_exact[str(net.network_address)] = entry
            else:
                self.ip_networks.append((net, entry))
            return entry
        if HASH_RE.match(v):
            entry.kind = "hash"
            self.hashes[v.lower()] = entry
            return entry
        if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", v):
            entry.kind = "domain"
            self.domains[v.lower()] = entry
            return entry
        return None


class IocIntel:
    """Multi-feed IOC store with provenance-preserving lookups."""

    def __init__(self) -> None:
        self.feeds: dict[str, IocFeed] = {}

    def add_feed(self, name: str, lines: list[str],
                 confidence: float | None = None) -> int:
        feed = IocFeed(name=name,
                       confidence=0.3 if confidence is None else confidence)
        added = 0
        for line in lines:
            if feed.add(line) is not None:
                added += 1
        self.feeds[name] = feed
        return added

    def load_json_feed(self, name: str, path: str,
                       confidence: float | None = None) -> int:
        """JSON feed: {"indicators": ["1.2.3.4", ...]} or a bare list."""
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            lines = list(data.get("indicators", []))
        elif isinstance(data, list):
            lines = data
        else:
            lines = []
        return self.add_feed(name, [str(x) for x in lines], confidence)

    def lookup_ip(self, ip: str) -> list[IocEntry]:
        hits: list[IocEntry] = []
        addr = ipaddress.ip_address(ip)
        for feed in self.feeds.values():
            e = feed.ip_exact.get(ip)
            if e:
                hits.append(e)
                continue
            for net, e2 in feed.ip_networks:
                if addr in net:
                    hits.append(e2)
                    break
        return hits

    def lookup_domain(self, domain: str) -> list[IocEntry]:
        d = domain.lower().rstrip(".")
        hits: list[IocEntry] = []
        for feed in self.feeds.values():
            e = feed.domains.get(d)
            if e is None:
                # suffix match: sub.evil.example.com hits evil.example.com
                idx = d.rfind("." + d.split(".")[-1])  # noop guard
                for dom, e2 in feed.domains.items():
                    if d.endswith("." + dom):
                        e = e2
                        break
            if e:
                hits.append(e)
        return hits

    def lookup_hash(self, h: str) -> list[IocEntry]:
        out: list[IocEntry] = []
        for feed in self.feeds.values():
            e = feed.hashes.get(h.lower())
            if e:
                out.append(e)
        return out

    def enrich(self, event_like: dict) -> list[dict]:
        """Advisory enrichment of one event's fields. Never mutates input."""
        out: list[dict] = []
        for ip in event_like.get("ips", []):
            for e in self.lookup_ip(str(ip)):
                out.append({"field": "ip", "value": str(ip),
                            "kind": e.kind, **e.provenance()})
        for dom in event_like.get("domains", []):
            for e in self.lookup_domain(str(dom)):
                out.append({"field": "domain", "value": str(dom),
                            "kind": e.kind, **e.provenance()})
        for h in event_like.get("hashes", []):
            for e in self.lookup_hash(str(h)):
                out.append({"field": "hash", "value": str(h),
                            "kind": e.kind, **e.provenance()})
        return out
