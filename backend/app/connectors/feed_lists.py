"""Keyless plain-text / NDJSON block lists."""
from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterator

from app.connectors.base import Indicator, register
from app.connectors.feed_common import (
    MAX_ITEMS_FIELD,
    FeedConnector,
    TextListFeed,
    parse_ts,
)


@register
class OpenPhish(TextListFeed):
    kind = "openphish"
    name = "OpenPhish Community"
    description = "Active phishing URLs from the OpenPhish community feed (refreshed every 12 h upstream)."
    homepage = "https://openphish.com/"
    feed_url = "https://openphish.com/feed.txt"
    ioc_types = ["url"]
    ioc_type = "url"
    list_categories = ["phishing"]
    list_tags = ["openphish"]
    confidence = 90
    default_schedule_minutes = 60
    default_reliability = "B"


@register
class EtCompromised(TextListFeed):
    kind = "et_compromised"
    name = "Emerging Threats compromised IPs"
    description = "Proofpoint Emerging Threats list of known compromised hosts."
    homepage = "https://rules.emergingthreats.net/"
    feed_url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    ioc_types = ["ip"]
    list_categories = ["compromised"]
    list_tags = ["emerging-threats"]
    confidence = 80
    default_schedule_minutes = 240
    default_reliability = "B"


@register
class CinsArmy(TextListFeed):
    kind = "cins_army"
    name = "CINS Army"
    description = "Collective Intelligence Network Security 'bad guys' list: scanners and brute-forcers."
    homepage = "https://cinsscore.com/"
    feed_url = "https://cinsscore.com/list/ci-badguys.txt"
    ioc_types = ["ip"]
    list_categories = ["scanner", "bruteforce"]
    list_tags = ["cins-army"]
    confidence = 70
    default_schedule_minutes = 120
    default_reliability = "C"


@register
class BlocklistDe(TextListFeed):
    kind = "blocklist_de"
    name = "blocklist.de (all)"
    description = "IPs reported for SSH, mail, FTP, web and other brute-force attacks in the last 48 h."
    homepage = "https://www.blocklist.de/"
    feed_url = "https://lists.blocklist.de/lists/all.txt"
    ioc_types = ["ip"]
    list_categories = ["bruteforce"]
    list_tags = ["blocklist-de"]
    confidence = 70
    default_schedule_minutes = 60
    default_reliability = "C"


@register
class TorExits(TextListFeed):
    kind = "tor_exits"
    name = "Tor exit nodes"
    description = "Current Tor exit relays from the Tor Project (a fact, not maliciousness: scored with the anonymizer penalty)."
    homepage = "https://check.torproject.org/"
    feed_url = "https://check.torproject.org/torbulkexitlist"
    ioc_types = ["ip"]
    list_categories = ["anonymizer"]
    list_tags = ["tor-exit"]
    confidence = 40  # being an exit is certain, maliciousness is not: lands in low/info unless corroborated
    default_schedule_minutes = 60
    default_reliability = "A"


@register
class PhishingArmy(TextListFeed):
    kind = "phishing_army"
    name = "Phishing Army"
    description = "Phishing domains aggregated from several public sources."
    homepage = "https://phishing.army/"
    feed_url = "https://phishing.army/download/phishing_army_blocklist.txt"
    ioc_types = ["domain"]
    ioc_type = "domain"
    list_categories = ["phishing"]
    list_tags = ["phishing-army"]
    confidence = 70
    default_schedule_minutes = 360
    default_reliability = "D"  # aggregate of other lists, noisy


@register
class Botvrij(TextListFeed):
    kind = "botvrij"
    name = "Botvrij.eu"
    description = "Network IOCs (domains and destination IPs) from botvrij.eu open-source malware analysis."
    homepage = "https://www.botvrij.eu/"
    feed_url = "https://www.botvrij.eu/data/ioclist.domain"
    ip_url = "https://www.botvrij.eu/data/ioclist.ip-dst"
    ioc_types = ["domain", "ip"]
    list_categories = ["malware"]
    list_tags = ["botvrij"]
    confidence = 70
    default_schedule_minutes = 720
    default_reliability = "C"

    def fetch(self) -> Iterator[Indicator]:
        def both() -> Iterator[Indicator]:
            yield from self._iter(self.feed_url, "domain")
            yield from self._iter(self.ip_url, "ip")
        return self.capped(both())


@register
class DshieldBlock(FeedConnector):
    kind = "dshield_block"
    name = "DShield top attacking networks"
    description = "SANS ISC DShield top 20 attacking /24 networks of the last 3 days."
    homepage = "https://isc.sans.edu/"
    feed_url = "https://feeds.dshield.org/block.txt"
    ioc_types = ["cidr"]
    default_schedule_minutes = 240
    default_reliability = "B"
    fields = [MAX_ITEMS_FIELD]

    def fetch(self) -> Iterator[Indicator]:
        def rows() -> Iterator[Indicator]:
            for line in self.data_lines(self.feed_url):
                cols = line.split("\t") if "\t" in line else line.split()
                if len(cols) < 3:
                    continue
                try:
                    net = ipaddress.ip_network(f"{cols[0]}/{int(cols[2])}", strict=False)
                except ValueError:
                    continue
                raw = {"attacks": cols[3]} if len(cols) > 3 else None
                if len(cols) > 4 and cols[4]:
                    raw = {**(raw or {}), "name": cols[4][:80]}
                yield Indicator(type="cidr", value=str(net), confidence=80, categories=["scanner"],
                                tags=["dshield"], raw=raw)
        return self.capped(rows())


@register
class SpamhausDrop(FeedConnector):
    kind = "spamhaus_drop"
    name = "Spamhaus DROP"
    description = "Spamhaus Don't Route Or Peer: hijacked or criminal-operated netblocks (IPv4 and IPv6)."
    homepage = "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"
    feed_url = "https://www.spamhaus.org/drop/drop_v4.json"
    v6_url = "https://www.spamhaus.org/drop/drop_v6.json"
    ioc_types = ["cidr"]
    default_schedule_minutes = 720
    default_reliability = "A"
    fields = [
        {"name": "include_v6", "label": "Include IPv6 DROP list", "type": "bool", "default": True},
        MAX_ITEMS_FIELD,
    ]

    def _parse(self, url: str) -> Iterator[Indicator]:
        for line in self.data_lines(url):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            cidr = rec.get("cidr") if isinstance(rec, dict) else None
            if not cidr:
                continue
            raw = {k: rec[k] for k in ("sblid", "rir") if rec.get(k)}
            sbl = rec.get("sblid")
            yield Indicator(
                type="cidr", value=cidr, confidence=90, categories=["suspicious"],
                tags=["spamhaus-drop", "hijacked"],
                ref=f"https://check.spamhaus.org/sbl/query/{sbl}" if sbl else None,
                raw=raw or None, last_seen=parse_ts(rec.get("timestamp")) if rec.get("timestamp") else None,
            )

    def fetch(self) -> Iterator[Indicator]:
        def both() -> Iterator[Indicator]:
            yield from self._parse(self.feed_url)
            if self.cfg("include_v6", True) not in (False, "false", 0):
                yield from self._parse(self.v6_url)
        return self.capped(both())
