"""Shared helpers for feed connectors: streaming, timestamps, type detection, categorisation."""
from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone

import httpx

from app.connectors.base import Connector, ConnectorError, Indicator

MAX_ITEMS_FIELD = {
    "name": "max_items", "label": "Max indicators per run", "type": "number", "default": 200000,
    "help": "Safety cap on how many indicators one run may ingest.",
}
ABUSECH_KEY_HELP = (
    "Optional abuse.ch Auth-Key (free at https://auth.abuse.ch). Required by abuse.ch for API "
    "access; bulk downloads may work without it."
)

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_TS_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d")


def refang(value: str) -> str:
    v = value.strip().strip('"').strip("'")
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def detect_type(value: str) -> str | None:
    """Best-effort ioc type of a raw value: ip | cidr | domain | url, or None."""
    v = refang(value)
    if not v or " " in v:
        return None
    if "://" in v:
        return "url"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr"
        except ValueError:
            return "url" if _DOMAIN_RE.match(v.split("/", 1)[0].lower()) else None
    host, _, port = v.rpartition(":")
    if host and port.isdigit():
        try:
            ipaddress.ip_address(host.strip("[]"))
            return "ip"
        except ValueError:
            return "domain" if _DOMAIN_RE.match(host.lower()) else None
    return "domain" if _DOMAIN_RE.match(v.lower().rstrip(".")) else None


def strip_port(value: str) -> str:
    """'1.2.3.4:443' -> '1.2.3.4', '[2001:db8::1]:443' -> '2001:db8::1'; others unchanged."""
    v = value.strip()
    if v.startswith("[") and "]" in v:
        return v[1:v.index("]")]
    host, sep, port = v.rpartition(":")
    if sep and port.isdigit() and host.count(":") == 0:
        return host
    return v


def parse_ts(value) -> datetime | None:
    """Parse ISO-8601, 'YYYY-mm-dd HH:MM:SS[ UTC]' or epoch seconds into an aware UTC datetime."""
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    s = str(value).strip().removesuffix(" UTC").removesuffix("Z")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        dt = None
        for fmt in _TS_FORMATS:
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


_CATEGORY_PATTERNS: list[tuple[str, re.Pattern]] = [
    (cat, re.compile(pat, re.I)) for cat, pat in [
        ("ransomware", r"\bransom\w*|\blockbit|\bconti\b|\bryuk\b|\bblackcat\b|\balphv\b|\bakira\b|\bclop\b|\brevil\b|\bblack ?basta\b"),
        ("c2", r"\bc2\b|\bc&c\b|\bcnc\b|command[- ]and[- ]control|\bcobalt ?strike\b|\bbeacon\b|\bsliver\b|\bbrute ?ratel\b|\bhavoc\b|botnet_cc"),
        ("botnet", r"\bbotnet\w*|\bmirai\b|\bmozi\b|\bemotet\b|\bq(?:ak)?bot\b|\btrickbot\b|\bgafgyt\b|\bdridex\b"),
        ("phishing", r"\bphish\w*|credential harvest\w*|\bsmish\w*"),
        ("exploit", r"\bexploit\w*|\bcve-\d|\blog4(?:j|shell)\b|\brce\b"),
        ("bruteforce", r"\bbrute[- ]?forc\w*|\bbruteforce\b|password spray\w*|credential stuffing"),
        ("scanner", r"\bscan(?:ner|ning|s)?\b|\bmass[- ]scan"),
        ("spam", r"\bspam\w*"),
        ("anonymizer", r"\btor\b|\bvpn\b|\banonymi\w*"),
        ("proxy", r"\bproxy\b|\bproxies\b"),
        ("malware", r"\bmalware\b|\btrojan\w*|\bstealer\b|\binfostealer\b|\brat\b|\bloader\b|\bdropper\b|\bbackdoor\b|"
                    r"\bpayload\w*|\bredline\b|\blumma\w*|\bagent ?tesla\b|\basyncrat\b|\bremcos\b|\bnjrat\b|\bwiper\b"),
        ("compromised", r"\bcompromised\b"),
    ]
]


def categorize(texts: Iterable[str | None], default: str | None = None) -> list[str]:
    """Map free-text labels (tags, malware families, titles) onto CATEGORIES by keyword."""
    blob = " | ".join(t for t in texts if t)
    cats = [cat for cat, pat in _CATEGORY_PATTERNS if pat.search(blob)]
    if not cats and default:
        cats = [default]
    return cats


def slug_tag(value: str) -> str:
    return re.sub(r"[^a-z0-9._:-]+", "-", value.strip().lower()).strip("-")[:64]


def _status_error(r: httpx.Response, url: str) -> ConnectorError | None:
    if r.status_code in (401, 403):
        return ConnectorError(f"HTTP {r.status_code}: authentication failed or key lacks access")
    if r.status_code == 429:
        return ConnectorError("HTTP 429: rate limit reached for this source (free tier quota)")
    if r.status_code >= 400:
        r.read()
        return ConnectorError(f"HTTP {r.status_code} from {httpx.URL(url).host}: {r.text[:200]}")
    return None


class FeedConnector(Connector):
    """Base for feed connectors: streamed line reading, per-run cap and a cheap probe test."""

    category = "feed"
    feed_url: str = ""

    def stream_lines(self, url: str, method: str = "GET", retries: int = 3, **kw) -> Iterator[str]:
        """Yield decoded lines without loading the body in memory; retries only before the first line."""
        for attempt in range(retries + 1):
            started = False
            try:
                with self.http.stream(method, url, **kw) as r:
                    if (r.status_code == 429 or r.status_code >= 500) and attempt < retries:
                        time.sleep(min(30.0, 2 ** attempt * 2))
                        continue
                    if err := _status_error(r, url):
                        raise err
                    for line in r.iter_lines():
                        started = True
                        yield line
                    return
            except httpx.HTTPError as e:
                if started or attempt >= retries:
                    raise ConnectorError(f"Network error reading {httpx.URL(url).host}: {e}") from e
                time.sleep(2 ** attempt)
        raise ConnectorError(f"{httpx.URL(url).host} kept failing (HTTP 429/5xx) after {retries} retries")

    def data_lines(self, url: str, comment: str = "#", **kw) -> Iterator[str]:
        """Stripped non-empty lines with comments (whole-line and trailing) removed."""
        for line in self.stream_lines(url, **kw):
            line = line.strip().lstrip("﻿")
            if not line or line.startswith(comment) or line.startswith(";"):
                continue
            if comment and f" {comment}" in line:
                line = line.split(f" {comment}", 1)[0].strip()
            elif comment and f"\t{comment}" in line:
                line = line.split(f"\t{comment}", 1)[0].strip()
            if line:
                yield line

    def probe(self, url: str, **kw) -> tuple[bool, str]:
        """Open the feed, read up to 50 lines and report whether data came back."""
        try:
            n = 0
            for line in self.stream_lines(url, retries=1, **kw):
                if line.strip() and not line.lstrip().startswith("#"):
                    n += 1
                if n >= 50:
                    break
        except ConnectorError as e:
            return False, str(e)
        return (True, "Feed reachable, data received") if n else (False, "Feed reachable but returned no data")

    def max_items(self) -> int:
        try:
            return max(1, int(self.cfg("max_items", 200000)))
        except (TypeError, ValueError):
            return 200000

    def capped(self, items: Iterable[Indicator]) -> Iterator[Indicator]:
        limit = self.max_items()
        for i, ind in enumerate(items):
            if i >= limit:
                return
            yield ind

    def abusech_headers(self) -> dict:
        return {"Auth-Key": self.secret} if self.secret else {}

    def test(self) -> tuple[bool, str]:
        return self.probe(self.feed_url, headers=self.abusech_headers() if self.key_optional else None)


class TextListFeed(FeedConnector):
    """One indicator per line (first token), fixed type, categories and confidence."""

    ioc_type: str = "ip"
    list_categories: list[str] = []
    list_tags: list[str] = []
    confidence: int = 70
    fields = [MAX_ITEMS_FIELD]

    def parse_line(self, line: str) -> str | None:
        token = line.split()[0].split(",")[0]
        return token or None

    def fetch(self) -> Iterator[Indicator]:
        return self.capped(self._iter(self.feed_url))

    def _iter(self, url: str, ioc_type: str | None = None) -> Iterator[Indicator]:
        for line in self.data_lines(url):
            value = self.parse_line(line)
            if not value:
                continue
            yield Indicator(
                type=ioc_type or self.ioc_type, value=value, confidence=self.confidence,
                categories=list(self.list_categories), tags=list(self.list_tags),
            )
