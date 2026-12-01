"""crt.sh Certificate Transparency: certificates issued for look-alike domains of your brand."""
from __future__ import annotations

import logging
from collections.abc import Iterable
from datetime import datetime, timezone

import httpx

from app.connectors.base import Connector, ConnectorError, Finding, register
from app.darkweb.matching import (
    MIN_TERM_LEN, fingerprint, is_safe_term, is_same_or_subdomain, levenshtein, split_domain,
)

log = logging.getLogger(__name__)
API = "https://crt.sh/"


def _parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def classify_lookalike(name: str, asset_domain: str, owned: list[str]) -> tuple[str, str] | None:
    """(dedupe key, severity) for a certificate name that imitates asset_domain, else None."""
    name = name.strip().lower().removeprefix("*.").rstrip(".")
    if not name or " " in name or "@" in name:
        return None
    if any(is_same_or_subdomain(name, d) for d in owned):
        return None
    sub, dom, suf = split_domain(name)
    label = split_domain(asset_domain)[1]
    if not dom or not suf or not is_safe_term(label):
        return None
    typo = len(dom) >= MIN_TERM_LEN and levenshtein(dom, label) <= (1 if len(label) <= 5 else 2)
    if label in dom or typo:
        return f"{dom}.{suf}", "high" if typo else "medium"
    if label in sub:
        return name, "medium"
    return None


@register
class CrtshLookalike(Connector):
    kind = "crtsh_lookalike"
    name = "crt.sh look-alike certificates"
    category = "darkweb"
    description = ("Certificate Transparency search for currently valid TLS certificates on domains "
                   "that imitate your brand (typosquats, phishing kits).")
    homepage = "https://crt.sh"
    default_schedule_minutes = 720
    default_reliability = "C"
    fields = [
        {"name": "max_results", "label": "Max look-alikes per asset", "type": "number", "default": 50},
        {"name": "max_age_days", "label": "Only certificates issued in the last N days (0 = all valid)",
         "type": "number", "default": 0},
    ]

    def test(self) -> tuple[bool, str]:
        try:
            self.get(API, params={"q": "example.com", "output": "json", "exclude": "expired"},
                     timeout=60.0, retries=0)
        except ConnectorError as e:
            return False, f"{e} (crt.sh is often slow; scans skip it gracefully)"
        return True, "OK - crt.sh reachable"

    def _certs(self, label: str) -> list[dict]:
        r = self.get(API, params={"q": f"%{label}%", "output": "json", "exclude": "expired"},
                     timeout=httpx.Timeout(60.0), retries=1)
        data = r.json()
        return data if isinstance(data, list) else []

    def search(self, assets: list[dict]) -> Iterable[Finding]:
        domains = [a for a in assets if a["kind"] == "domain"]
        owned = [a["value"].strip().lower() for a in domains]
        now = datetime.now(timezone.utc)
        max_age = int(self.cfg("max_age_days", 0) or 0)
        done_labels: set[str] = set()
        for a in domains:
            label = split_domain(a["value"])[1]
            if not is_safe_term(label) or label in done_labels:
                continue
            done_labels.add(label)
            try:
                certs = self._certs(label)
            except (ConnectorError, ValueError) as e:
                log.warning("crt.sh query for %r skipped: %s", label, e)
                self.warnings.append(f"{label}: {e}"[:300])
                continue
            found: dict[str, dict] = {}
            for c in certs:
                not_after, not_before = _parse_ts(c.get("not_after")), _parse_ts(c.get("not_before"))
                if not_after and not_after < now:
                    continue
                if max_age and not_before and (now - not_before).days > max_age:
                    continue
                for name in str(c.get("name_value") or c.get("common_name") or "").split("\n"):
                    hit = classify_lookalike(name, a["value"], owned)
                    if not hit:
                        continue
                    key, sev = hit
                    cur = found.setdefault(key, {"severity": sev, "names": set(), "cert": c})
                    cur["names"].add(name.strip().lower().removeprefix("*."))
                    if sev == "high":
                        cur["severity"] = "high"
            ranked = sorted(found.items(), key=lambda kv: (kv[1]["severity"] != "high", kv[0]))
            for key, info in ranked[: int(self.cfg("max_results", 50))]:
                c = info["cert"]
                yield Finding(
                    asset_value=a["value"], source=self.kind,
                    title=f"Look-alike domain with TLS certificate: {key} (imitates {a['value']})",
                    url=f"https://crt.sh/?id={c.get('id')}" if c.get("id") else f"https://crt.sh/?q={key}",
                    severity=info["severity"],
                    fingerprint=fingerprint(self.kind, a["value"], key),
                    data={
                        "lookalike": key, "names": sorted(info["names"])[:20],
                        "issuer": c.get("issuer_name"), "not_before": c.get("not_before"),
                        "not_after": c.get("not_after"), "cert_id": c.get("id"),
                        "_material": info["severity"],
                    },
                )
