"""Connector contract (docs/ARCHITECTURE.md "Connector contract") and registry."""
from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

import httpx

CATEGORIES = [
    "c2", "botnet", "ransomware", "malware", "phishing", "exploit", "bruteforce", "scanner",
    "spam", "anonymizer", "proxy", "suspicious", "compromised",
]
USER_AGENT = "Jassi-TI/1.0 (+https://github.com/jassi-ti)"


@dataclass
class Indicator:
    type: str
    value: str
    confidence: int = 70
    categories: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    ref: str | None = None
    raw: dict | None = None


@dataclass
class Finding:
    asset_value: str
    source: str
    title: str
    url: str | None
    severity: str
    fingerprint: str
    data: dict = field(default_factory=dict)


class ConnectorError(Exception):
    """A connector failed in a way worth showing to the operator verbatim."""


class Connector:
    kind: str = ""
    name: str = ""
    category: str = "feed"  # feed | enrichment | darkweb
    description: str = ""
    homepage: str = ""
    requires_key: bool = False
    key_optional: bool = False
    key_help: str = ""
    ioc_types: list[str] = []
    default_schedule_minutes: int = 60
    default_reliability: str = "C"
    fields: list[dict] = []
    deprecated: bool = False  # upstream retired it: hidden from first-run seeding and the wizard

    def __init__(self, config: dict | None, secret: str | None, http: httpx.Client, state: dict | None = None):
        self.config = config or {}
        self.secret = secret
        self.http = http
        # Persisted incremental cursor (connectors.state). Feeds update it during fetch(); jobs saves it
        # only after a successful ingest, so a failed run re-pulls from the previous cursor.
        self.state: dict = dict(state or {})
        self.warnings: list[str] = []  # non-fatal per-item failures (DarkWatch reports them in run stats)

    # --- helpers -------------------------------------------------------------------------
    def get(self, url: str, **kw) -> httpx.Response:
        return request_with_retry(self.http, "GET", url, **kw)

    def post(self, url: str, **kw) -> httpx.Response:
        return request_with_retry(self.http, "POST", url, **kw)

    def cfg(self, name: str, default=None):
        v = self.config.get(name)
        if v in (None, ""):
            for f in self.fields:
                if f["name"] == name:
                    return f.get("default", default)
            return default
        return v

    # --- interface -----------------------------------------------------------------------
    def test(self) -> tuple[bool, str]:
        return True, "OK"

    def fetch(self) -> Iterable[Indicator]:
        return []

    def enrich(self, type: str, value: str) -> dict:
        return {}

    def search(self, assets: list[dict]) -> Iterable[Finding]:
        return []

    @classmethod
    def meta(cls) -> dict:
        return {
            "kind": cls.kind, "name": cls.name, "category": cls.category,
            "description": cls.description, "homepage": cls.homepage,
            "requires_key": cls.requires_key, "key_optional": cls.key_optional,
            "key_help": cls.key_help, "ioc_types": cls.ioc_types,
            "default_schedule_minutes": cls.default_schedule_minutes,
            "default_reliability": cls.default_reliability, "fields": cls.fields,
            "deprecated": cls.deprecated,
        }


REGISTRY: dict[str, type[Connector]] = {}


def register(cls: type[Connector]) -> type[Connector]:
    REGISTRY[cls.kind] = cls
    return cls


def make_http(timeout: float = 60.0) -> httpx.Client:
    return httpx.Client(
        timeout=timeout, follow_redirects=True, headers={"User-Agent": USER_AGENT}
    )


def request_with_retry(http: httpx.Client, method: str, url: str, retries: int = 3, **kw) -> httpx.Response:
    """3 retries with backoff on network errors, 429 and 5xx. Raises ConnectorError with a clear message."""
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            r = http.request(method, url, **kw)
            if r.status_code == 429 or r.status_code >= 500:
                if attempt < retries:
                    wait = min(30.0, float(r.headers.get("retry-after", 2 ** attempt * 2)) if str(r.headers.get("retry-after", "")).isdigit() else 2 ** attempt * 2)
                    time.sleep(wait)
                    continue
            if r.status_code in (401, 403):
                raise ConnectorError(f"HTTP {r.status_code}: authentication failed or key lacks access")
            if r.status_code == 429:
                raise ConnectorError("HTTP 429: rate limit reached for this source (free tier quota)")
            if r.status_code >= 400:
                raise ConnectorError(f"HTTP {r.status_code} from {httpx.URL(url).host}: {r.text[:200]}")
            return r
        except httpx.HTTPError as e:
            last = e
            if attempt < retries:
                time.sleep(2 ** attempt)
                continue
    raise ConnectorError(f"Network error contacting {httpx.URL(url).host}: {last}")
