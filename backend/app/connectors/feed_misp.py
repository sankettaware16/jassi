"""MISP instance: network attributes via /attributes/restSearch."""
from __future__ import annotations

import time
from collections.abc import Iterator

import httpx

from app.connectors.base import (
    USER_AGENT,
    ConnectorError,
    Indicator,
    register,
    request_with_retry,
)
from app.connectors.feed_common import (
    MAX_ITEMS_FIELD,
    FeedConnector,
    categorize,
    parse_ts,
    slug_tag,
)

_MISP_TYPES = {
    "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "url": "url",
    "ip-dst|port": "ip", "ip-src|port": "ip",
}
PAGE_SIZE = 5000
CURSOR_OVERLAP_SECONDS = 600


@register
class Misp(FeedConnector):
    kind = "misp"
    name = "MISP"
    description = "Pull IDS-flagged network attributes (IPs, domains, URLs) from your own or a community MISP."
    homepage = "https://www.misp-project.org/"
    requires_key = True
    key_help = "MISP automation key: MISP -> Administration -> List Auth Keys."
    ioc_types = ["ip", "domain", "url"]
    default_schedule_minutes = 60
    default_reliability = "B"
    fields = [
        {"name": "url", "label": "MISP URL", "type": "text", "default": "", "help": "e.g. https://misp.example.org"},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True},
        {"name": "lookback_days", "label": "Look-back days", "type": "number", "default": 7,
         "help": "First run only; later runs continue from the last successful run."},
        {"name": "to_ids_only", "label": "Only attributes flagged for IDS", "type": "bool", "default": True},
        {"name": "confidence", "label": "Confidence for MISP attributes", "type": "number", "default": 75},
        MAX_ITEMS_FIELD,
    ]

    def _base(self) -> str:
        base = str(self.cfg("url", "") or "").strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ConnectorError("Set the MISP URL (http:// or https://)")
        return base

    def _headers(self) -> dict:
        return {"Authorization": self.secret or "", "Accept": "application/json",
                "Content-Type": "application/json"}

    def _client(self) -> tuple[httpx.Client, bool]:
        if self.cfg("verify_tls", True) in (False, "false", 0):
            return httpx.Client(timeout=self.http.timeout, verify=False, follow_redirects=True,
                                headers={"User-Agent": USER_AGENT}), True
        return self.http, False

    def _call(self, method: str, path: str, **kw) -> httpx.Response:
        client, own = self._client()
        try:
            return request_with_retry(client, method, f"{self._base()}{path}", headers=self._headers(), **kw)
        finally:
            if own:
                client.close()

    def test(self) -> tuple[bool, str]:
        if not self.secret:
            return False, "A MISP auth key is required"
        try:
            ver = self._call("GET", "/servers/getVersion").json()
        except (ConnectorError, ValueError) as e:
            return False, str(e)
        return True, f"Connected to MISP {ver.get('version', '')}".strip()

    def _attributes(self) -> Iterator[dict]:
        days = max(1, int(self.cfg("lookback_days", 7) or 7))
        body: dict = {"returnFormat": "json", "type": list(_MISP_TYPES), "last": f"{days}d",
                      "includeEventTags": True, "limit": PAGE_SIZE}
        try:
            cursor = int(self.state.get("timestamp") or 0)
        except (TypeError, ValueError):
            cursor = 0
        if cursor > 0:  # incremental: attributes changed since the last successful run
            del body["last"]
            body["timestamp"] = cursor
        if self.cfg("to_ids_only", True) not in (False, "false", 0):
            body["to_ids"] = True
        cap = self.max_items()
        page, seen = 1, 0
        while seen < cap:
            try:
                data = self._call("POST", "/attributes/restSearch", json={**body, "page": page}).json()
            except ValueError as e:
                raise ConnectorError("MISP returned invalid JSON") from e
            attrs = (data.get("response") or {}).get("Attribute") or [] if isinstance(data, dict) else []
            yield from attrs
            seen += len(attrs)
            if len(attrs) < PAGE_SIZE:
                return
            page += 1

    def fetch(self) -> Iterator[Indicator]:
        if not self.secret:
            raise ConnectorError("A MISP auth key is required")
        base = self._base()
        conf = int(self.cfg("confidence", 75) or 75)
        started = int(time.time())

        def rows() -> Iterator[Indicator]:
            for a in self._attributes():
                atype = a.get("type", "")
                itype = _MISP_TYPES.get(atype)
                value = str(a.get("value") or "")
                if not itype or not value:
                    continue
                if "|" in atype:
                    value = value.split("|", 1)[0]
                tag_names = [t.get("name", "") for t in (a.get("Tag") or []) if isinstance(t, dict)]
                event = a.get("Event") or {}
                cats = categorize([a.get("comment"), event.get("info"), *tag_names], default="suspicious")
                seen = parse_ts(a.get("last_seen")) or parse_ts(a.get("timestamp"))
                tags = ["misp", *[slug_tag(t) for t in tag_names if not t.lower().startswith("tlp:")][:8]]
                yield Indicator(
                    type=itype, value=value, confidence=conf, categories=cats, tags=tags,
                    first_seen=parse_ts(a.get("first_seen")) or seen, last_seen=seen,
                    ref=f"{base}/events/view/{a.get('event_id')}" if a.get("event_id") else None,
                    raw={"misp_type": atype, "event_id": a.get("event_id"),
                         "event": (event.get("info") or "")[:120],
                         "tlp": next((t for t in tag_names if t.lower().startswith("tlp:")), None)},
                )
            self.state["timestamp"] = started - CURSOR_OVERLAP_SECONDS  # full pass done: next run is incremental
        return self.capped(rows())
