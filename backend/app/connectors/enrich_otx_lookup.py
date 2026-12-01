"""AlienVault OTX indicator lookup: pulse count and whitelist validation."""
from __future__ import annotations

from urllib.parse import quote

import tldextract

from app.connectors.base import Connector, ConnectorError, register
from app.connectors.enrich_common import get_json, result

API = "https://otx.alienvault.com/api/v1"
_tld = tldextract.TLDExtract(suffix_list_urls=())


def section(type_: str, value: str) -> str:
    if type_ == "ip":
        return "IPv6" if ":" in value else "IPv4"
    if type_ == "domain":
        ext = _tld(value)
        return "hostname" if ext.subdomain else "domain"
    if type_ == "url":
        return "url"
    raise ConnectorError(f"OTX does not support type {type_}")


def parse(type_: str, value: str, data: dict | None) -> dict:
    sec = section(type_, value)
    link = f"https://otx.alienvault.com/indicator/{sec.lower() if sec not in ('IPv4', 'IPv6') else 'ip'}/{value}"
    if not data:
        return result("unknown", "Not found in OTX", link)
    pi = data.get("pulse_info") or {}
    count = int(pi.get("count") or 0)
    validation = [v.get("source") or v.get("name") for v in (data.get("validation") or []) if isinstance(v, dict)]
    if validation and count < 5:
        verdict = "clean"
    elif count >= 5:
        verdict = "malicious"
    elif count:
        verdict = "suspicious"
    else:
        verdict = "unknown"
    pulses = [{"name": p.get("name"), "created": p.get("created"), "tags": (p.get("tags") or [])[:5]}
              for p in (pi.get("pulses") or [])[:5]]
    families = sorted({(m.get("display_name") or m.get("id")) for m in
                       ((pi.get("related") or {}).get("alienvault") or {}).get("malware_families", [])
                       if isinstance(m, dict)} - {None})[:10]
    details = {"pulse_count": count, "pulses": pulses, "malware_families": families,
               "validation": validation[:5], "country": data.get("country_name"), "asn": data.get("asn")}
    summary = f"In {count} OTX pulse(s)" + (f"; allowlisted by {', '.join(validation[:2])}" if validation else "")
    return result(verdict, summary, link, details, score=count)


@register
class OTXLookup(Connector):
    kind = "otx_lookup"
    name = "AlienVault OTX lookup"
    category = "enrichment"
    description = "How many OTX community pulses reference an IP, domain or URL."
    homepage = "https://otx.alienvault.com"
    requires_key = True
    key_help = "otx.alienvault.com → Settings → OTX Key"
    ioc_types = ["ip", "domain", "url"]
    default_reliability = "C"

    def _headers(self) -> dict:
        if not self.secret:
            raise ConnectorError("OTX API key is not configured")
        return {"X-OTX-API-KEY": self.secret}

    def test(self) -> tuple[bool, str]:
        try:
            me = get_json(self.http, f"{API}/users/me", headers=self._headers()) or {}
            return True, f"API key accepted (user {me.get('username', '?')})"
        except ConnectorError as e:
            return False, str(e)

    def enrich(self, type: str, value: str) -> dict:
        sec = section(type, value)
        v = quote(value, safe="") if type == "url" else value
        return parse(type, value, get_json(self.http, f"{API}/indicators/{sec}/{v}/general", headers=self._headers()))
