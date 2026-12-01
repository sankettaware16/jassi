"""AbuseIPDB /check enrichment: abuse confidence score and report counts for one IP."""
from __future__ import annotations

from app.connectors.base import Connector, ConnectorError, register
from app.connectors.enrich_common import get_json, result

API = "https://api.abuseipdb.com/api/v2/check"


def parse(value: str, data: dict | None) -> dict:
    link = f"https://www.abuseipdb.com/check/{value}"
    d = (data or {}).get("data") or {}
    if not d:
        return result("unknown", "No information in AbuseIPDB", link)
    score = int(d.get("abuseConfidenceScore") or 0)
    reports = int(d.get("totalReports") or 0)
    if d.get("isWhitelisted"):
        verdict = "clean"
    elif score >= 75:
        verdict = "malicious"
    elif score >= 25 or reports:
        verdict = "suspicious"
    else:
        verdict = "clean"
    details = {k: d.get(k) for k in ("totalReports", "numDistinctUsers", "lastReportedAt", "countryCode",
                                     "isp", "domain", "usageType", "isTor", "isWhitelisted")}
    summary = f"Abuse confidence {score}% from {reports} report(s) by {d.get('numDistinctUsers', 0)} user(s)"
    return result(verdict, summary, link, details, score=score)


@register
class AbuseIPDBCheck(Connector):
    kind = "abuseipdb_check"
    name = "AbuseIPDB lookup"
    category = "enrichment"
    description = "Abuse confidence score and community reports for an IP (free: 1,000 checks/day)."
    homepage = "https://www.abuseipdb.com"
    requires_key = True
    key_help = "abuseipdb.com → Account → API"
    ioc_types = ["ip"]
    default_reliability = "B"
    fields = [{"name": "max_age_days", "label": "Report window (days)", "type": "number", "default": 90}]

    def _check(self, ip: str) -> dict | None:
        if not self.secret:
            raise ConnectorError("AbuseIPDB API key is not configured")
        return get_json(self.http, API, params={"ipAddress": ip, "maxAgeInDays": int(self.cfg("max_age_days", 90))},
                        headers={"Key": self.secret, "Accept": "application/json"})

    def test(self) -> tuple[bool, str]:
        try:
            self._check("8.8.8.8")
            return True, "API key accepted"
        except ConnectorError as e:
            return False, str(e)

    def enrich(self, type: str, value: str) -> dict:
        if type != "ip":
            raise ConnectorError("AbuseIPDB supports IP addresses only")
        return parse(value, self._check(value))
