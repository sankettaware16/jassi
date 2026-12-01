"""ransomware.live: victims posted on ransomware leak sites (keyless public API)."""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from urllib.parse import quote

from app.connectors.base import Connector, ConnectorError, Finding, register
from app.darkweb.matching import (
    contains_term, fingerprint, is_safe_term, is_same_or_subdomain, root_label,
)

log = logging.getLogger(__name__)
API = "https://api.ransomware.live/v2"
_HOST_RE = re.compile(r"(?:https?://)?([a-z0-9][a-z0-9.-]*\.[a-z]{2,})", re.I)


def _victim_hosts(v: dict) -> set[str]:
    hosts: set[str] = set()
    for key in ("domain", "website"):
        raw = (v.get(key) or "").strip().lower()
        m = _HOST_RE.match(raw)
        if m:
            hosts.add(m.group(1).removeprefix("www."))
    for m in _HOST_RE.finditer(v.get("victim") or ""):
        hosts.add(m.group(1).lower().removeprefix("www."))
    return hosts


def match_victim(asset: dict, v: dict) -> str | None:
    """Severity if the victim matches the asset: critical on exact domain, high on name match."""
    kind, value = asset["kind"], asset["value"].strip().lower()
    name = v.get("victim") or v.get("post_title") or ""
    if kind == "domain":
        if any(is_same_or_subdomain(h, value) for h in _victim_hosts(v)):
            return "critical"
        label = root_label(value)
        if is_safe_term(label) and (
            contains_term(name, label) or any(contains_term(h, label) for h in _victim_hosts(v))
        ):
            return "high"
    elif kind in ("brand", "keyword"):
        if contains_term(name, value) or any(contains_term(h, value) for h in _victim_hosts(v)):
            return "high"
    elif kind == "email":
        dom = value.rpartition("@")[2]
        if dom and any(is_same_or_subdomain(h, dom) for h in _victim_hosts(v)):
            return "high"
    return None


@register
class RansomwareLive(Connector):
    kind = "ransomware_live"
    name = "ransomware.live victims"
    category = "darkweb"
    description = ("Victims announced on ransomware gang leak sites, aggregated by ransomware.live. "
                   "Alerts when your domain, brand or keyword appears as a victim.")
    homepage = "https://www.ransomware.live"
    default_schedule_minutes = 360
    default_reliability = "B"
    fields = [
        {"name": "historical_search", "label": "Also search full victim history per asset",
         "type": "bool", "default": True,
         "help": "One search request per domain/brand asset (max 10 per scan)."},
        {"name": "max_search_assets", "label": "Max assets searched per scan", "type": "number",
         "default": 10},
    ]

    def test(self) -> tuple[bool, str]:
        try:
            data = self.get(f"{API}/recentvictims").json()
        except (ConnectorError, ValueError) as e:
            return False, str(e)
        return True, f"OK - {len(data)} recent victims"

    def _victims(self, assets: list[dict]) -> list[dict]:
        victims = list(self.get(f"{API}/recentvictims").json() or [])
        if self.cfg("historical_search", True):
            terms: list[str] = []
            for a in assets:
                if a["kind"] == "domain":
                    t = root_label(a["value"])
                elif a["kind"] in ("brand", "keyword"):
                    t = a["value"].strip()
                else:
                    continue
                if is_safe_term(t) and t.lower() not in terms:
                    terms.append(t.lower())
            for t in terms[: int(self.cfg("max_search_assets", 10))]:
                try:
                    victims.extend(self.get(f"{API}/searchvictims/{quote(t, safe='')}").json() or [])
                except (ConnectorError, ValueError) as e:
                    if str(e).startswith("HTTP 404"):  # API answers 404 "No victims found" = no hits
                        continue
                    log.warning("ransomware.live search %r failed: %s", t, e)
                    self.warnings.append(f"search {t!r} failed: {e}"[:300])
        return [v for v in victims if isinstance(v, dict)]

    def search(self, assets: list[dict]) -> Iterable[Finding]:
        if not assets:
            return
        seen: set[str] = set()
        for v in self._victims(assets):
            name = v.get("victim") or v.get("post_title") or ""
            group = v.get("group") or v.get("group_name") or "unknown"
            for a in assets:
                sev = match_victim(a, v)
                if not sev:
                    continue
                fp = fingerprint(self.kind, group, name, a["value"])
                if fp in seen:
                    continue
                seen.add(fp)
                yield Finding(
                    asset_value=a["value"], source=self.kind,
                    title=f"Ransomware leak-site victim: {name} (group {group})",
                    url=v.get("url") or v.get("claim_url") or None, severity=sev, fingerprint=fp,
                    data={
                        "victim": name, "group": group, "domain": v.get("domain"),
                        "country": v.get("country"), "activity": v.get("activity"),
                        "attack_date": v.get("attackdate"), "discovered": v.get("discovered"),
                        "description": (v.get("description") or "")[:500],
                        "claim_url": v.get("claim_url") or None,
                        "match": "domain" if sev == "critical" else "name",
                        "_material": sev,
                    },
                )
