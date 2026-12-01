"""Notification routing: dispatch events to enabled channels by event type and minimum severity."""
from __future__ import annotations

import copy
import logging
import threading
import time
from collections import deque

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_config
from app.models import NotifyChannel
from app.notify.channels import CATALOG, Message, NotifyError, send
from app.security import decrypt_secret

log = logging.getLogger(__name__)
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
EVENTS = ["darkweb.finding", "ti.critical", "connector.error", "output.error"]
RATE_LIMIT = 30
RATE_WINDOW = 3600.0
EVENT_PATHS = {"darkweb": "/darkweb", "ti": "/iocs", "connector": "/connectors", "output": "/outputs"}

_lock = threading.Lock()
_sent: dict[int, deque] = {}
_suppressed: dict[int, int] = {}


def channel_catalog() -> list[dict]:
    """Channel kinds with their config fields and secret label, for the UI."""
    return copy.deepcopy(CATALOG)


def _link(event: str, data: dict | None) -> str:
    base = get_config().app_base_url.rstrip("/")
    path = (data or {}).get("path") or EVENT_PATHS.get(event.split(".")[0], "/")
    return base + (path if str(path).startswith("/") else "/" + str(path))


def _take_slot(channel_id: int) -> tuple[bool, int]:
    """(allowed, suppressed_count_to_report). At most RATE_LIMIT messages per channel per hour."""
    now = time.monotonic()
    with _lock:
        q = _sent.setdefault(channel_id, deque())
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            _suppressed[channel_id] = _suppressed.get(channel_id, 0) + 1
            return False, 0
        q.append(now)
        return True, _suppressed.pop(channel_id, 0)


def reset_rate_limits() -> None:
    with _lock:
        _sent.clear()
        _suppressed.clear()


def _wants(ch: NotifyChannel, event: str, severity: str) -> bool:
    events = ch.events or []
    if event not in events and "*" not in events:
        return False
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(ch.min_severity or "high", 3)


def dispatch(db: Session, event: str, severity: str, title: str, body: str, data: dict | None = None) -> int:
    """Send to every enabled channel subscribed to event with min_severity <= severity. Never raises."""
    try:
        channels = db.scalars(select(NotifyChannel).where(NotifyChannel.enabled.is_(True))).all()
    except Exception:
        log.exception("notify: could not load channels")
        return 0
    sent = 0
    for ch in channels:
        try:
            if not _wants(ch, event, severity):
                continue
            ok, suppressed = _take_slot(ch.id)
            if not ok:
                log.warning("notify: channel %s rate-limited, dropped %s", ch.id, event)
                continue
            text = body
            if suppressed:
                text += (f"\n\n(Digest: {suppressed} earlier notification(s) were suppressed by the "
                         f"{RATE_LIMIT}/hour rate limit. Review them in Jassi.)")
            m = Message(event=event, severity=severity, title=title, body=text,
                        link=_link(event, data), data=data or {})
            send(ch.kind, ch.config or {}, decrypt_secret(ch.secret_enc), m)
            sent += 1
        except NotifyError as e:
            log.warning("notify: channel %s (%s) failed: %s", ch.id, ch.kind, e)
        except Exception:
            log.exception("notify: channel %s (%s) failed", ch.id, ch.kind)
    return sent


def send_test(channel_row: NotifyChannel) -> tuple[bool, str]:
    """Send a test message to one channel (bypasses routing and rate limit)."""
    m = Message(event="test", severity="info", title="Jassi test notification",
                body="If you can read this, the channel is configured correctly.",
                link=_link("test", None), data={})
    try:
        send(channel_row.kind, channel_row.config or {}, decrypt_secret(channel_row.secret_enc), m)
    except NotifyError as e:
        return False, str(e)
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:200]}"
    return True, "Test message sent"
