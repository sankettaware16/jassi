"""Shodan enrichment: host API with a key, free InternetDB without one (IP only)."""
from __future__ import annotations

from app.connectors.base import Connector, ConnectorError, register
from app.connectors.enrich_common import get_json, result

MALICIOUS_TAGS = {"malware", "c2", "compromised", "botnet"}
SUSPICIOUS_TAGS = {"tor", "proxy", "vpn", "scanner", "honeypot", "self-signed", "doublepulsar"}


def parse(value: str, data: dict | None, full: bool) -> dict:
    link = f"https://www.shodan.io/host/{value}"
    if not data:
        return result("unknown", "No information in Shodan", link)
    ports = sorted({int(p) for p in (data.get("ports") or [])})
    vulns = data.get("vulns") or []
    vulns = sorted(vulns.keys() if isinstance(vulns, dict) else vulns)
    tags = [str(t).lower() for t in (data.get("tags") or [])]
    if MALICIOUS_TAGS & set(tags):
        verdict = "malicious"
    elif SUSPICIOUS_TAGS & set(tags) or vulns:
        verdict = "suspicious"
    else:
        verdict = "unknown"
    details = {"ports": ports[:50], "vulns": vulns[:20], "tags": tags[:20],
               "hostnames": (data.get("hostnames") or [])[:10], "source": "host" if full else "internetdb"}
    if full:
        details.update(org=data.get("org"), isp=data.get("isp"), asn=data.get("asn"),
                       country=data.get("country_name"), os=data.get("os"), last_update=data.get("last_update"))
    else:
        details["cpes"] = (data.get("cpes") or [])[:20]
    summary = f"{len(ports)} open port(s)" + (f", {len(vulns)} known CVE(s)" if vulns else "") + \
        (f", tags: {', '.join(tags[:5])}" if tags else "")
    return result(verdict, summary, link, details)


@register
class Shodan(Connector):
    kind = "shodan"
    name = "Shodan"
    category = "enrichment"
    description = "Open ports, CVEs and tags for an IP. Works without a key via the free InternetDB."
    homepage = "https://www.shodan.io"
    key_optional = True
    key_help = "Optional: account.shodan.io API key for full host details"
    ioc_types = ["ip"]
    default_reliability = "B"

    def test(self) -> tuple[bool, str]:
        try:
            if self.secret:
                info = get_json(self.http, "https://api.shodan.io/api-info", params={"key": self.secret}) or {}
                return True, f"API key accepted (plan {info.get('plan', '?')}, {info.get('query_credits', '?')} query credits)"
            get_json(self.http, "https://internetdb.shodan.io/1.1.1.1")
            return True, "InternetDB reachable (no key: basic data)"
        except ConnectorError as e:
            return False, str(e)

    def enrich(self, type: str, value: str) -> dict:
        if type != "ip":
            raise ConnectorError("Shodan supports IP addresses only")
        if self.secret:
            data = get_json(self.http, f"https://api.shodan.io/shodan/host/{value}", params={"key": self.secret, "minify": "true"})
            return parse(value, data, True)
        return parse(value, get_json(self.http, f"https://internetdb.shodan.io/{value}"), False)
