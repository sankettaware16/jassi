"""AlienVault OTX subscribed pulses."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

from app.connectors.base import ConnectorError, Indicator, register
from app.connectors.feed_common import (
    MAX_ITEMS_FIELD,
    FeedConnector,
    categorize,
    parse_ts,
    slug_tag,
)

OTX_API = "https://otx.alienvault.com/api/v1"
CURSOR_OVERLAP = timedelta(minutes=10)
_TS_FMT = "%Y-%m-%dT%H:%M:%S"
_OTX_TYPES = {"IPv4": "ip", "IPv6": "ip", "domain": "domain", "hostname": "domain", "URL": "url", "CIDR": "cidr"}


def _families(pulse: dict) -> list[str]:
    out = []
    for f in pulse.get("malware_families") or []:
        name = f.get("display_name") or f.get("id") if isinstance(f, dict) else f
        if isinstance(name, str) and name:
            out.append(name)
    return out


@register
class OtxPulses(FeedConnector):
    kind = "otx_pulses"
    name = "AlienVault OTX pulses"
    description = "Indicators from the OTX pulses you subscribe to (incremental by modification time)."
    homepage = "https://otx.alienvault.com/"
    requires_key = True
    key_help = "Free OTX API key: otx.alienvault.com -> Settings -> OTX Key. Subscribe to pulses/users to receive data."
    ioc_types = ["ip", "domain", "url", "cidr"]
    default_schedule_minutes = 120
    default_reliability = "C"
    fields = [
        {"name": "lookback_days", "label": "Look-back days", "type": "number", "default": 7,
         "help": "First run: pulses modified within this window. Later runs continue from the last successful run."},
        {"name": "max_pages", "label": "Max pages (50 pulses each)", "type": "number", "default": 20},
        {"name": "confidence", "label": "Confidence for OTX indicators", "type": "number", "default": 60},
        MAX_ITEMS_FIELD,
    ]

    def _headers(self) -> dict:
        return {"X-OTX-API-KEY": self.secret or "", "Accept": "application/json"}

    def test(self) -> tuple[bool, str]:
        if not self.secret:
            return False, "An OTX API key is required"
        try:
            me = self.get(f"{OTX_API}/user/me", headers=self._headers()).json()
        except (ConnectorError, ValueError) as e:
            return False, str(e)
        return True, f"Authenticated as {me.get('username', 'OTX user')}"

    def _since(self) -> str:
        cursor = parse_ts(self.state.get("modified_since"))
        if cursor is not None:
            return cursor.astimezone(timezone.utc).strftime(_TS_FMT)
        days = int(self.cfg("lookback_days", 7) or 7)
        return (datetime.now(timezone.utc) - timedelta(days=max(1, days))).strftime(_TS_FMT)

    def _pulses(self) -> Iterator[dict]:
        since = self._since()
        url: str | None = f"{OTX_API}/pulses/subscribed"
        params: dict | None = {"modified_since": since, "limit": 50}
        for _ in range(max(1, int(self.cfg("max_pages", 20) or 20))):
            if not url:
                return
            try:
                page = self.get(url, headers=self._headers(), params=params).json()
            except ValueError as e:
                raise ConnectorError("OTX returned invalid JSON") from e
            yield from page.get("results") or []
            url, params = page.get("next"), None

    def fetch(self) -> Iterator[Indicator]:
        if not self.secret:
            raise ConnectorError("An OTX API key is required")
        conf = int(self.cfg("confidence", 60) or 60)
        now = datetime.now(timezone.utc)

        def rows() -> Iterator[Indicator]:
            for pulse in self._pulses():
                families = _families(pulse)
                ptags = [t for t in pulse.get("tags") or [] if isinstance(t, str)]
                cats = categorize([pulse.get("name"), *ptags, *families], default="suspicious")
                tags = ["otx", *[slug_tag(f) for f in families][:5], *[slug_tag(t) for t in ptags][:5]]
                if pulse.get("adversary"):
                    tags.append(slug_tag(pulse["adversary"]))
                ref = f"https://otx.alienvault.com/pulse/{pulse.get('id')}"
                modified = parse_ts(pulse.get("modified"))
                for ind in pulse.get("indicators") or []:
                    itype = _OTX_TYPES.get(ind.get("type", ""))
                    if not itype or not ind.get("indicator") or ind.get("is_active") == 0:
                        continue
                    exp = parse_ts(ind.get("expiration"))
                    if exp and exp < now:
                        continue
                    created = parse_ts(ind.get("created"))
                    yield Indicator(
                        type=itype, value=ind["indicator"], confidence=conf, categories=list(cats),
                        tags=list(dict.fromkeys(t for t in tags if t)), first_seen=created,
                        last_seen=max(filter(None, [created, modified]), default=None), ref=ref,
                        raw={"pulse": (pulse.get("name") or "")[:120], "otx_type": ind.get("type"),
                             "tlp": pulse.get("TLP") or pulse.get("tlp")},
                    )
            # Every page was consumed: the next run continues from this run's start (minus overlap).
            self.state["modified_since"] = (now - CURSOR_OVERLAP).strftime(_TS_FMT)
        return self.capped(rows())
