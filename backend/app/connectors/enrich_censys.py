"""Censys Platform v3 host enrichment (personal access token)."""
from __future__ import annotations

from app.connectors.base import Connector, ConnectorError, register
from app.connectors.enrich_common import get_json, result

API = "https://api.platform.censys.io/v3/global/asset/host"
ACCEPT = "application/vnd.censys.api.v3.host.v1+json"
AUTH_HINT = ("Use a Censys Platform Personal Access Token (platform.censys.io → Account → API). "
             "Free accounts may need an Organization ID or may lack API access to host lookups.")


def parse(value: str, data: dict | None) -> dict:
    link = f"https://platform.censys.io/hosts/{value}"
    res = ((data or {}).get("result") or {}).get("resource") or {}
    if not res:
        return result("unknown", "No information in Censys", link)
    services = res.get("services") or []
    ports = sorted({s.get("port") for s in services if s.get("port") is not None})
    protocols = sorted({str(s.get("protocol")) for s in services if s.get("protocol")})
    threats: set[str] = set()
    labels: set[str] = set()
    for item in [res, *services]:
        for t in item.get("threats") or []:
            threats.add(str(t.get("name") or t.get("id") or t) if isinstance(t, dict) else str(t))
        for lab in item.get("labels") or []:
            labels.add(str(lab.get("value")) if isinstance(lab, dict) else str(lab))
    vulns = {str(v.get("id")) for s in services for v in (s.get("vulns") or []) if isinstance(v, dict)}
    if threats:
        verdict = "malicious"
    elif vulns or {"c2", "tor", "open-proxy", "honeypot"} & {x.lower() for x in labels}:
        verdict = "suspicious"
    else:
        verdict = "unknown"
    asys = res.get("autonomous_system") or {}
    loc = res.get("location") or {}
    details = {"ports": ports[:50], "protocols": protocols[:20], "threats": sorted(threats)[:10],
               "labels": sorted(labels)[:20], "vulns": sorted(vulns)[:20], "asn": asys.get("asn"),
               "as_name": asys.get("name"), "country": loc.get("country")}
    summary = f"{len(services)} service(s)" + (f", threats: {', '.join(sorted(threats)[:3])}" if threats else "") + \
        (f", {len(vulns)} CVE(s)" if vulns else "")
    return result(verdict, summary, link, details)


@register
class Censys(Connector):
    kind = "censys"
    name = "Censys"
    category = "enrichment"
    description = "Internet-wide scan data for an IP: services, labels, threats (Censys Platform API)."
    homepage = "https://platform.censys.io"
    requires_key = True
    key_help = "Censys Platform personal access token"
    ioc_types = ["ip"]
    default_reliability = "B"
    fields = [{"name": "organization_id", "label": "Organization ID (optional)", "type": "text", "default": "",
               "help": "Required by some Censys plans; find it in platform.censys.io settings."}]

    def _lookup(self, ip: str) -> dict | None:
        if not self.secret:
            raise ConnectorError("Censys personal access token is not configured")
        params = {"organization_id": self.cfg("organization_id")} if self.cfg("organization_id") else None
        return get_json(self.http, f"{API}/{ip}", params=params, auth_hint=AUTH_HINT,
                        headers={"Authorization": f"Bearer {self.secret}", "Accept": ACCEPT})

    def test(self) -> tuple[bool, str]:
        try:
            self._lookup("8.8.8.8")
            return True, "Token accepted"
        except ConnectorError as e:
            return False, str(e)

    def enrich(self, type: str, value: str) -> dict:
        if type != "ip":
            raise ConnectorError("Censys supports IP addresses only")
        return parse(value, self._lookup(value))
