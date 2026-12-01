"""Hudson Rock Cavalier free OSINT API: infostealer-infected machines holding credentials for your assets."""
from __future__ import annotations

import logging
from collections.abc import Iterable

from app.connectors.base import Connector, ConnectorError, Finding, register
from app.darkweb.matching import count_bucket, fingerprint

log = logging.getLogger(__name__)
API = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


def domain_severity(employees: int, users: int, third_parties: int) -> str | None:
    if employees > 0:
        return "critical"
    if users > 0:
        return "high"
    if third_parties > 0:
        return "medium"
    return None


@register
class HudsonRockCavalier(Connector):
    kind = "hudsonrock_cavalier"
    name = "Hudson Rock infostealer exposure"
    category = "darkweb"
    description = ("Counts of employees, customers and third parties whose credentials for your domain "
                   "were stolen by infostealer malware; per-email infection lookups.")
    homepage = "https://www.hudsonrock.com/free-tools"
    default_schedule_minutes = 720
    default_reliability = "B"
    fields = [
        {"name": "max_assets", "label": "Max assets per scan", "type": "number", "default": 25},
    ]

    def test(self) -> tuple[bool, str]:
        try:
            d = self.get(f"{API}/search-by-domain", params={"domain": "example.com"}).json()
        except (ConnectorError, ValueError) as e:
            return False, str(e)
        return True, f"OK - index holds {d.get('totalStealers', 'n/a')} stealer logs"

    def _domain(self, domain: str) -> Finding | None:
        d = self.get(f"{API}/search-by-domain", params={"domain": domain}).json()
        emp, usr, tp = (int(d.get(k) or 0) for k in ("employees", "users", "third_parties"))
        sev = domain_severity(emp, usr, tp)
        if not sev:
            return None
        buckets = (count_bucket(emp), count_bucket(usr), count_bucket(tp))
        urls = (d.get("data") or {}).get("employees_urls") or []
        return Finding(
            asset_value=domain, source=self.kind,
            title=(f"Infostealer exposure for {domain}: {emp} employees, {usr} users, "
                   f"{tp} third parties compromised"),
            url=f"https://www.hudsonrock.com/search/domain/{domain}", severity=sev,
            fingerprint=fingerprint(self.kind, "domain", domain, *buckets),
            data={
                "employees": emp, "users": usr, "third_parties": tp,
                "total": int(d.get("total") or 0),
                "last_employee_compromised": d.get("last_employee_compromised"),
                "last_user_compromised": d.get("last_user_compromised"),
                "employee_urls": [u.get("url") for u in urls[:10] if isinstance(u, dict)],
                "stealer_families": d.get("stealerFamilies") if isinstance(d.get("stealerFamilies"), dict) else None,
                "_material": ",".join(buckets),
            },
        )

    def _email(self, email: str) -> Finding | None:
        d = self.get(f"{API}/search-by-email", params={"email": email}).json()
        stealers = [s for s in (d.get("stealers") or []) if isinstance(s, dict)]
        if not stealers:
            return None
        corp = sum(int(s.get("total_corporate_services") or 0) for s in stealers)
        dates = sorted({str(s.get("date_compromised") or "")[:10] for s in stealers})
        return Finding(
            asset_value=email, source=self.kind,
            title=f"{email} found on {len(stealers)} infostealer-infected machine(s)",
            url="https://www.hudsonrock.com/free-tools", severity="critical" if corp > 0 else "high",
            fingerprint=fingerprint(self.kind, "email", email, *dates),
            data={
                "machines": len(stealers), "corporate_services": corp, "dates_compromised": dates,
                "infections": [
                    {k: s.get(k) for k in ("date_compromised", "operating_system", "computer_name",
                                           "malware_path", "antiviruses", "total_corporate_services",
                                           "total_user_services")}
                    for s in stealers[:10]
                ],
                "_material": ",".join(dates),
            },
        )

    def search(self, assets: list[dict]) -> Iterable[Finding]:
        targets = [a for a in assets if a["kind"] in ("domain", "email")]
        errors = 0
        for a in targets[: int(self.cfg("max_assets", 25))]:
            try:
                f = self._domain(a["value"]) if a["kind"] == "domain" else self._email(a["value"])
            except (ConnectorError, ValueError) as e:
                errors += 1
                log.warning("hudsonrock lookup failed for asset %s: %s", a["id"], e)
                self.warnings.append(f"asset {a['id']}: {e}"[:300])
                if errors >= 3:
                    raise ConnectorError(f"Hudson Rock lookups failing: {e}") from e
                continue
            if f:
                yield f
