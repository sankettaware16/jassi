"""AbuseIPDB blacklist (free plan: 5 blacklist calls/day)."""
from __future__ import annotations

from collections.abc import Iterator

from app.connectors.base import ConnectorError, Indicator, register
from app.connectors.feed_common import MAX_ITEMS_FIELD, FeedConnector, parse_ts

ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2"


@register
class AbuseIPDBBlacklist(FeedConnector):
    kind = "abuseipdb_blacklist"
    name = "AbuseIPDB blacklist"
    description = "Most-reported abusive IPs with AbuseIPDB's confidence score (free plan: 5 pulls/day, 10k IPs)."
    homepage = "https://www.abuseipdb.com/"
    requires_key = True
    key_help = "Free API key: abuseipdb.com -> Account -> API. Free plan allows 5 blacklist calls per day."
    ioc_types = ["ip"]
    default_schedule_minutes = 360
    default_reliability = "B"
    fields = [
        {"name": "confidenceMinimum", "label": "Minimum confidence (25-100)", "type": "number", "default": 90},
        {"name": "limit", "label": "Max IPs (free plan max 10000)", "type": "number", "default": 10000},
        MAX_ITEMS_FIELD,
    ]

    def _headers(self) -> dict:
        return {"Key": self.secret or "", "Accept": "application/json"}

    def test(self) -> tuple[bool, str]:
        if not self.secret:
            return False, "An AbuseIPDB API key is required"
        try:
            self.get(f"{ABUSEIPDB_API}/check", headers=self._headers(), params={"ipAddress": "127.0.0.1"})
        except ConnectorError as e:
            return False, str(e)
        return True, "API key accepted (used 1 check, not a blacklist call)"

    def fetch(self) -> Iterator[Indicator]:
        if not self.secret:
            raise ConnectorError("An AbuseIPDB API key is required")
        conf_min = min(100, max(25, int(self.cfg("confidenceMinimum", 90) or 90)))
        limit = max(1, int(self.cfg("limit", 10000) or 10000))
        r = self.get(f"{ABUSEIPDB_API}/blacklist", headers=self._headers(),
                     params={"confidenceMinimum": conf_min, "limit": limit})
        try:
            data = r.json().get("data") or []
        except (ValueError, AttributeError) as e:
            raise ConnectorError("AbuseIPDB returned invalid JSON") from e

        def rows() -> Iterator[Indicator]:
            for rec in data:
                ip = rec.get("ipAddress")
                if not ip:
                    continue
                try:
                    conf = int(rec.get("abuseConfidenceScore") or conf_min)
                except (TypeError, ValueError):
                    conf = conf_min
                yield Indicator(
                    type="ip", value=ip, confidence=conf, categories=["suspicious"], tags=["abuseipdb"],
                    last_seen=parse_ts(rec.get("lastReportedAt")),
                    ref=f"https://www.abuseipdb.com/check/{ip}",
                    raw={k: rec[k] for k in ("countryCode", "abuseConfidenceScore") if rec.get(k) is not None} or None,
                )
        return self.capped(rows())
