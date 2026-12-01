"""Indicator lifecycle maintenance (ARCHITECTURE "Lifecycle")."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.iocs.allowlist import Allowlist
from app.iocs.scoring import rescore
from app.models import IOC, AllowEntry, AuditLog, Run
from app.settings_store import get_all

log = logging.getLogger(__name__)

PURGE_CHUNK = 10000
SWEEP_CHUNK = 5000
NON_ACTIVE = ("expired", "allowlisted", "false_positive", "revoked")


def _stamp(now: datetime):
    """updated_at for a lifecycle write: never older than the writing transaction, so an output
    sync whose watermark was taken after `now` (but before this commit) still sees the change."""
    return func.greatest(now, func.now())


def _set_status(db: Session, ids: list[int], status: str, now: datetime) -> int:
    n = 0
    for i in range(0, len(ids), SWEEP_CHUNK):
        n += db.execute(
            update(IOC).where(IOC.id.in_(ids[i:i + SWEEP_CHUNK]), IOC.status != status)
            .values(status=status, status_changed_at=now, updated_at=_stamp(now))
            .execution_options(synchronize_session=False)
        ).rowcount
    return n


def allowlist_sweep(db: Session, now: datetime) -> tuple[int, int]:
    """Active IOCs matching the allowlist → 'allowlisted'; allowlisted IOCs no longer matching
    any entry → 'active' (rescore/expiry then decide). Returns (allowlisted, released)."""
    allow = Allowlist.load(db, now)
    to_allow: list[int] = []
    to_release: list[int] = []
    last_id = 0
    while True:
        rows = db.execute(
            select(IOC.id, IOC.type, IOC.value, IOC.status)
            .where(IOC.id > last_id, IOC.status.in_(("active", "allowlisted")))
            .order_by(IOC.id).limit(SWEEP_CHUNK)
        ).all()
        if not rows:
            break
        for r in rows:
            hit = allow.matches(r.type, r.value)
            if r.status == "active" and hit:
                to_allow.append(r.id)
            elif r.status == "allowlisted" and not hit:
                to_release.append(r.id)
        last_id = rows[-1].id
    return _set_status(db, to_allow, "allowlisted", now), _set_status(db, to_release, "active", now)


def expire(db: Session, settings: dict, now: datetime) -> int:
    """Active → expired when not seen within TTL[type] or score below expire_below_score."""
    n = 0
    for type_, days in settings["ttl_days"].items():
        n += db.execute(
            update(IOC).where(
                IOC.status == "active", IOC.type == type_,
                IOC.last_seen < now - timedelta(days=int(days)),
            ).values(status="expired", status_changed_at=now, updated_at=_stamp(now))
            .execution_options(synchronize_session=False)
        ).rowcount
    n += db.execute(
        update(IOC).where(IOC.status == "active", IOC.score < int(settings["expire_below_score"]))
        .values(status="expired", status_changed_at=now, updated_at=_stamp(now))
        .execution_options(synchronize_session=False)
    ).rowcount
    return n


def set_expiry(db: Session, settings: dict) -> int:
    n = 0
    for type_, days in settings["ttl_days"].items():
        target = IOC.last_seen + timedelta(days=int(days))
        n += db.execute(
            update(IOC).where(
                IOC.status == "active", IOC.type == type_, IOC.expires_at.is_distinct_from(target)
            ).values(expires_at=target).execution_options(synchronize_session=False)
        ).rowcount
    return n


def _purge_chunked(db: Session, model, where) -> int:
    total = 0
    while True:
        ids = list(db.scalars(select(model.id).where(*where).limit(PURGE_CHUNK)))
        if not ids:
            return total
        total += db.execute(
            delete(model).where(model.id.in_(ids)).execution_options(synchronize_session=False)
        ).rowcount
        db.commit()


def run_maintenance(db: Session, now: datetime | None = None) -> dict:
    """Full maintenance pass; commits after each step. Returns per-step counts."""
    now = now or datetime.now(timezone.utc)
    settings = get_all(db)
    stats: dict = {}

    stats["allowlist_entries_expired"] = db.execute(
        delete(AllowEntry).where(AllowEntry.expires_at.is_not(None), AllowEntry.expires_at <= now)
    ).rowcount
    db.commit()

    stats["allowlisted"], stats["released"] = allowlist_sweep(db, now)
    db.commit()

    stats["rescored"] = rescore(db, None, settings, now)
    db.commit()

    stats["expired"] = expire(db, settings, now)
    db.commit()

    stats["expiry_set"] = set_expiry(db, settings)
    db.commit()

    retention = now - timedelta(days=int(settings["retention_days"]))
    stats["purged_iocs"] = _purge_chunked(
        db, IOC, [IOC.status.in_(NON_ACTIVE), IOC.status_changed_at < retention]
    )
    runs_cut = now - timedelta(days=int(settings["runs_retention_days"]))
    stats["purged_runs"] = _purge_chunked(
        db, Run, [Run.started_at < runs_cut, Run.status.in_(("ok", "error"))]
    )
    audit_days = settings.get("audit_retention_days")
    if audit_days:
        stats["purged_audit"] = _purge_chunked(
            db, AuditLog, [AuditLog.at < now - timedelta(days=int(audit_days))]
        )
    stats["active"] = db.scalar(select(func.count()).select_from(IOC).where(IOC.status == "active"))
    db.commit()
    return stats
