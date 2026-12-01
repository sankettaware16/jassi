"""Firewall External Dynamic Lists: block lists and 'removed' (unblock) lists."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import IOC
from app.outputs.sync import severity_filter

EDL_TYPES = ("ip", "cidr", "domain", "url")


def edl_list(db: Session, ioc_type: str, min_severity: str = "high", limit: int = 0) -> list[str]:
    """Active indicator values of one type at or above min_severity, best score first, capped at limit."""
    if ioc_type not in EDL_TYPES:
        raise ValueError(f"unsupported EDL type {ioc_type!r}")
    q = (select(IOC.value)
         .where(IOC.type == ioc_type, IOC.status == "active", severity_filter(min_severity))
         .order_by(IOC.score.desc(), IOC.id.asc()))
    if limit and limit > 0:
        q = q.limit(limit)
    return list(db.execute(q).scalars())


def edl_removed(db: Session, ioc_type: str, since_hours: int = 24) -> list[str]:
    """Values that left the block list (expired, allowlisted, false positive, revoked) in the last N hours."""
    if ioc_type not in EDL_TYPES:
        raise ValueError(f"unsupported EDL type {ioc_type!r}")
    since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(since_hours), 24 * 90)))
    q = (select(IOC.value)
         .where(IOC.type == ioc_type, IOC.status != "active", IOC.status_changed_at >= since)
         .order_by(IOC.status_changed_at.desc(), IOC.id.asc()))
    return list(db.execute(q).scalars())
