"""abuse.ch feeds: URLhaus, Feodo Tracker, SSLBL and ThreatFox."""
from __future__ import annotations

import csv
from collections.abc import Iterator
from urllib.parse import quote

from app.connectors.base import ConnectorError, Indicator, register
from app.connectors.feed_common import (
    ABUSECH_KEY_HELP,
    MAX_ITEMS_FIELD,
    FeedConnector,
    categorize,
    parse_ts,
    slug_tag,
    strip_port,
)


@register
class URLhaus(FeedConnector):
    kind = "urlhaus"
    name = "abuse.ch URLhaus"
    description = "Malware distribution URLs added in the last 30 days (online URLs weighted higher)."
    homepage = "https://urlhaus.abuse.ch/"
    feed_url = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    requires_key = True
    key_help = ("Free abuse.ch Auth-Key from https://auth.abuse.ch/. "
                "Required for URLhaus exports.")
    ioc_types = ["url"]
    default_schedule_minutes = 60
    default_reliability = "B"
    fields = [
        {"name": "online_only", "label": "Only URLs currently online", "type": "bool", "default": False},
        MAX_ITEMS_FIELD,
    ]

    def _export_url(self) -> str:
        if not self.secret:
            raise ConnectorError("URLhaus exports need an abuse.ch Auth-Key (free at https://auth.abuse.ch)")
        return self.feed_url.format(key=quote(self.secret.strip(), safe=""))

    def test(self) -> tuple[bool, str]:
        try:
            url = self._export_url()
        except ConnectorError as e:
            return False, str(e)
        return self.probe(url, headers=self.abusech_headers())

    def fetch(self) -> Iterator[Indicator]:
        online_only = self.cfg("online_only", False) in (True, "true", 1)
        export_url = self._export_url()

        def rows() -> Iterator[Indicator]:
            lines = self.data_lines(export_url, headers=self.abusech_headers())
            for row in csv.reader(lines):
                if len(row) < 4 or not row[2].startswith(("http://", "https://")):
                    continue
                uid, added, url, status = row[0], row[1], row[2], row[3]
                online = status.strip().lower() == "online"
                if online_only and not online:
                    continue
                threat = row[5] if len(row) > 5 else ""
                tags = [slug_tag(t) for t in (row[6] if len(row) > 6 else "").split(",") if t.strip()]
                cats = categorize(tags)
                if threat == "malware_download" or not cats:
                    cats = ["malware", *[c for c in cats if c != "malware"]]
                yield Indicator(
                    type="url", value=url, confidence=90 if online else 60, categories=cats,
                    tags=["urlhaus", *tags[:10]], first_seen=parse_ts(added),
                    last_seen=parse_ts(row[4]) if len(row) > 4 and row[4] else parse_ts(added),
                    ref=row[7] if len(row) > 7 and row[7] else f"https://urlhaus.abuse.ch/url/{uid}/",
                    raw={"status": status, "threat": threat},
                )
        return self.capped(rows())


@register
class FeodoTracker(FeedConnector):
    kind = "feodo_tracker"
    name = "abuse.ch Feodo Tracker"
    description = "Botnet C2 servers (Dridex, Emotet, QakBot, Pikabot, ...) tracked by abuse.ch."
    homepage = "https://feodotracker.abuse.ch/"
    feed_url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    key_optional = True
    key_help = ABUSECH_KEY_HELP
    ioc_types = ["ip"]
    default_schedule_minutes = 60
    default_reliability = "A"
    fields = [MAX_ITEMS_FIELD]

    def fetch(self) -> Iterator[Indicator]:
        r = self.get(self.feed_url, headers=self.abusech_headers())
        try:
            data = r.json()
        except ValueError as e:
            raise ConnectorError("Feodo Tracker returned invalid JSON") from e
        if isinstance(data, dict):
            data = data.get("data") or []

        def rows() -> Iterator[Indicator]:
            for rec in data:
                ip = rec.get("ip_address") if isinstance(rec, dict) else None
                if not ip:
                    continue
                malware = rec.get("malware") or ""
                online = str(rec.get("status", "")).lower() == "online"
                yield Indicator(
                    type="ip", value=ip, confidence=100 if online else 75, categories=["c2", "botnet"],
                    tags=["feodo-tracker", *([slug_tag(malware)] if malware else [])],
                    first_seen=parse_ts(rec.get("first_seen")),
                    last_seen=parse_ts(rec.get("last_online")) or parse_ts(rec.get("first_seen")),
                    ref=f"https://feodotracker.abuse.ch/browse/host/{ip}/",
                    raw={k: rec.get(k) for k in ("port", "status", "malware", "as_number", "country") if rec.get(k) is not None},
                )
        return self.capped(rows())


@register
class SslblIp(FeedConnector):
    kind = "sslbl_ip"
    deprecated = True
    name = "abuse.ch SSLBL botnet C2 IPs"
    description = ("Botnet C2 IPs identified by malicious SSL certificates. Deprecated by abuse.ch on "
                   "2025-01-03 (the list is now empty); kept for compatibility and mirrors.")
    homepage = "https://sslbl.abuse.ch/"
    feed_url = "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"
    key_optional = True
    key_help = ABUSECH_KEY_HELP
    ioc_types = ["ip"]
    default_schedule_minutes = 60
    default_reliability = "A"
    fields = [MAX_ITEMS_FIELD]

    def fetch(self) -> Iterator[Indicator]:
        def rows() -> Iterator[Indicator]:
            lines = self.data_lines(self.feed_url, headers=self.abusech_headers())
            for row in csv.reader(lines):
                if len(row) < 2 or not row[1].strip():
                    continue
                seen = parse_ts(row[0])
                if seen is None:
                    continue
                yield Indicator(
                    type="ip", value=row[1].strip(), confidence=90, categories=["c2"], tags=["sslbl"],
                    first_seen=seen, last_seen=seen,
                    ref=f"https://sslbl.abuse.ch/ip/{row[1].strip()}/",
                    raw={"port": row[2].strip()} if len(row) > 2 else None,
                )
        return self.capped(rows())


_TF_THREAT = {"botnet_cc": ["c2"], "payload_delivery": ["malware"], "payload": ["malware"]}
_TF_TYPES = {"ip:port": "ip", "domain": "domain", "url": "url"}


@register
class ThreatFox(FeedConnector):
    kind = "threatfox"
    name = "abuse.ch ThreatFox"
    description = "Community IOCs (C2 IPs, payload domains/URLs) with malware family and confidence."
    homepage = "https://threatfox.abuse.ch/"
    api_url = "https://threatfox-api.abuse.ch/api/v1/"
    requires_key = True
    key_help = ("Free abuse.ch Auth-Key from https://auth.abuse.ch/. "
                "Required: the ThreatFox API rejects requests without it.")
    ioc_types = ["ip", "domain", "url"]
    default_schedule_minutes = 60
    default_reliability = "B"
    fields = [
        {"name": "days", "label": "Look-back days (1-7)", "type": "number", "default": 1},
        MAX_ITEMS_FIELD,
    ]

    def _query(self, body: dict) -> dict:
        r = self.post(self.api_url, json=body, headers=self.abusech_headers())
        try:
            data = r.json()
        except ValueError as e:
            raise ConnectorError("ThreatFox returned invalid JSON") from e
        status = data.get("query_status")
        if status not in ("ok", "no_result"):
            hint = " (an abuse.ch Auth-Key is required)" if not self.secret else ""
            raise ConnectorError(f"ThreatFox query failed: {status}{hint}")
        return data

    def test(self) -> tuple[bool, str]:
        try:
            self._query({"query": "get_iocs", "days": 1})
        except ConnectorError as e:
            return False, str(e)
        return True, "ThreatFox API reachable"

    def fetch(self) -> Iterator[Indicator]:
        try:
            days = min(7, max(1, int(self.cfg("days", 1))))
        except (TypeError, ValueError):
            days = 1
        data = self._query({"query": "get_iocs", "days": days}).get("data")
        if not isinstance(data, list):
            data = []

        def rows() -> Iterator[Indicator]:
            for rec in data:
                itype = _TF_TYPES.get(rec.get("ioc_type", ""))
                value = rec.get("ioc")
                if not itype or not value:
                    continue
                if itype == "ip":
                    value = strip_port(value)
                malware = rec.get("malware_printable") or ""
                tags = [slug_tag(t) for t in (rec.get("tags") or []) if isinstance(t, str) and t.strip()]
                cats = list(_TF_THREAT.get(rec.get("threat_type", ""), []))
                cats += [c for c in categorize([malware, *tags]) if c not in cats]
                try:
                    conf = int(rec.get("confidence_level") or 50)
                except (TypeError, ValueError):
                    conf = 50
                yield Indicator(
                    type=itype, value=value, confidence=conf, categories=cats or ["malware"],
                    tags=["threatfox", *([slug_tag(malware)] if malware else []), *tags[:8]],
                    first_seen=parse_ts(rec.get("first_seen")),
                    last_seen=parse_ts(rec.get("last_seen")) or parse_ts(rec.get("first_seen")),
                    ref=f"https://threatfox.abuse.ch/ioc/{rec.get('id')}/" if rec.get("id") else None,
                    raw={"threat_type": rec.get("threat_type"), "malware": rec.get("malware"),
                         "ioc": rec.get("ioc")[:200]},
                )
        return self.capped(rows())

