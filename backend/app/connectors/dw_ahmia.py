"""Ahmia: clearnet search engine over Tor onion services."""
from __future__ import annotations

import html
import logging
import re
import time
from collections.abc import Iterable
from urllib.parse import parse_qs, urlsplit

from app.connectors.base import Connector, ConnectorError, Finding, register
from app.darkweb.matching import contains_term, fingerprint, search_terms

log = logging.getLogger(__name__)
BASE = "https://ahmia.fi"
_FORM_RE = re.compile(r'<form[^>]*id="searchForm".*?</form>', re.S | re.I)
_HIDDEN_RE = re.compile(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', re.I)
_RESULT_RE = re.compile(r'<li class="result">(.*?)</li>', re.S | re.I)
_HREF_RE = re.compile(r'<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)
_P_RE = re.compile(r"<p>(.*?)</p>", re.S | re.I)
_CITE_RE = re.compile(r"<cite>(.*?)</cite>", re.S | re.I)
_SEEN_RE = re.compile(r'data-timestamp="([^"]*)"', re.I)
_TAG_RE = re.compile(r"<[^>]+>")


def _text(s: str) -> str:
    return " ".join(html.unescape(_TAG_RE.sub(" ", s)).split())


def parse_results(page: str) -> list[dict]:
    """Ahmia result list -> [{title, description, onion, url, last_seen}]."""
    out = []
    for block in _RESULT_RE.findall(page):
        a = _HREF_RE.search(block)
        if not a:
            continue
        href = html.unescape(a.group(1))
        url = parse_qs(urlsplit(href).query).get("redirect_url", [href])[0]
        p, cite, seen = _P_RE.search(block), _CITE_RE.search(block), _SEEN_RE.search(block)
        out.append({
            "title": _text(a.group(2))[:300],
            "description": _text(p.group(1))[:500] if p else "",
            "onion": _text(cite.group(1)) if cite else urlsplit(url).hostname or "",
            "url": url,
            "last_seen": seen.group(1) if seen else None,
        })
    return out


def parse_token(page: str) -> dict[str, str]:
    form = _FORM_RE.search(page)
    return dict(_HIDDEN_RE.findall(form.group(0))) if form else {}


@register
class AhmiaSearch(Connector):
    kind = "ahmia_search"
    name = "Ahmia onion search"
    category = "darkweb"
    description = ("Searches Tor onion sites indexed by Ahmia for your domains, emails, brands and "
                   "keywords (markets, forums, leak pages).")
    homepage = "https://ahmia.fi"
    default_schedule_minutes = 720
    default_reliability = "D"
    fields = [
        {"name": "max_assets", "label": "Max assets per scan", "type": "number", "default": 10,
         "help": "One request per asset; assets rotate across scans when you have more."},
        {"name": "max_results", "label": "Max results per asset", "type": "number", "default": 20},
        {"name": "delay_seconds", "label": "Delay between requests (s)", "type": "number",
         "default": 2},
    ]

    def test(self) -> tuple[bool, str]:
        try:
            self.get(f"{BASE}/")
        except ConnectorError as e:
            return False, str(e)
        return True, "OK - ahmia.fi reachable"

    def _batch(self, assets: list[dict]) -> list[dict]:
        cap = max(1, min(int(self.cfg("max_assets", 10)), 10))
        usable = [a for a in assets if search_terms(a)]
        if len(usable) <= cap:
            return usable
        start = (int(time.time() // 3600) * cap) % len(usable)
        return (usable[start:] + usable[:start])[:cap]

    def search(self, assets: list[dict]) -> Iterable[Finding]:
        batch = self._batch(assets)
        if not batch:
            return
        token = parse_token(self.get(f"{BASE}/").text)
        delay = float(self.cfg("delay_seconds", 2))
        for i, a in enumerate(batch):
            term = search_terms(a)[0]
            if i and delay:
                time.sleep(delay)
            try:
                page = self.get(f"{BASE}/search/", params={"q": term, **token}).text
            except ConnectorError as e:
                log.warning("ahmia search failed for asset %s: %s", a["id"], e)
                self.warnings.append(f"asset {a['id']}: {e}"[:300])
                continue
            exact = a["kind"] in ("domain", "email")
            n = 0
            for r in parse_results(page):
                hay = f"{r['title']} {r['description']} {r['url']}"
                if not contains_term(hay, term):
                    continue
                n += 1
                if n > int(self.cfg("max_results", 20)):
                    break
                yield Finding(
                    asset_value=a["value"], source=self.kind,
                    title=f"'{term}' mentioned on onion site: {r['title'][:150]}",
                    url=r["url"], severity="high" if exact else "medium",
                    fingerprint=fingerprint(self.kind, a["value"], r["url"]),
                    data={**r, "term": term, "_material": r["title"]},
                )
