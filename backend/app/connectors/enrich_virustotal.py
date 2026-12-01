"""VirusTotal v3 enrichment (IP, domain, URL reputation from last_analysis_stats)."""
from __future__ import annotations

import base64
import hashlib

from app.connectors.base import Connector, ConnectorError, register
from app.connectors.enrich_common import Throttle, get_json, result

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui"
THROTTLE = Throttle(4)


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def parse(type_: str, value: str, data: dict | None) -> dict:
    if type_ == "ip":
        link = f"{GUI}/ip-address/{value}"
    elif type_ == "domain":
        link = f"{GUI}/domain/{value}"
    else:
        link = f"{GUI}/url/{hashlib.sha256(value.encode()).hexdigest()}"
    if not data or "data" not in data:
        return result("unknown", "Not found in VirusTotal", link)
    a = data["data"].get("attributes", {})
    st = a.get("last_analysis_stats") or {}
    mal, sus = int(st.get("malicious", 0)), int(st.get("suspicious", 0))
    harmless, und = int(st.get("harmless", 0)), int(st.get("undetected", 0))
    total = mal + sus + harmless + und
    if mal >= 3:
        verdict = "malicious"
    elif mal or sus:
        verdict = "suspicious"
    elif total:
        verdict = "clean"
    else:
        verdict = "unknown"
    details = {"stats": st, "reputation": a.get("reputation"), "tags": (a.get("tags") or [])[:10]}
    if type_ == "ip":
        details.update(as_owner=a.get("as_owner"), asn=a.get("asn"), country=a.get("country"))
    elif type_ == "domain":
        details.update(registrar=a.get("registrar"),
                       categories=sorted(set((a.get("categories") or {}).values()))[:8])
    else:
        details.update(title=a.get("title"), final_url=a.get("last_final_url"))
    summary = f"{mal}/{total} engines flag as malicious" + (f", {sus} suspicious" if sus else "")
    return result(verdict, summary, link, details, score=mal)


@register
class VirusTotal(Connector):
    kind = "virustotal"
    name = "VirusTotal"
    category = "enrichment"
    description = "Multi-engine reputation for IPs, domains and URLs (free API: 4 lookups/min, 500/day)."
    homepage = "https://www.virustotal.com"
    requires_key = True
    key_help = "VirusTotal profile → API key"
    ioc_types = ["ip", "domain", "url"]
    default_reliability = "B"
    fields = [{"name": "requests_per_minute", "label": "Requests per minute", "type": "number",
               "default": 4, "help": "4 on the free tier; raise for premium keys."}]

    def _get(self, path: str) -> dict | None:
        if not self.secret:
            raise ConnectorError("VirusTotal API key is not configured")
        THROTTLE.acquire(int(self.cfg("requests_per_minute", 4) or 4))
        return get_json(self.http, f"{API}{path}", headers={"x-apikey": self.secret})

    def test(self) -> tuple[bool, str]:
        try:
            self._get("/ip_addresses/8.8.8.8")
            return True, "API key accepted"
        except ConnectorError as e:
            return False, str(e)

    def enrich(self, type: str, value: str) -> dict:
        path = {"ip": f"/ip_addresses/{value}", "domain": f"/domains/{value}",
                "url": f"/urls/{url_id(value)}"}.get(type)
        if path is None:
            raise ConnectorError(f"VirusTotal does not support type {type}")
        return parse(type, value, self._get(path))
