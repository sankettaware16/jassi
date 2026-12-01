"""Dashboard: one aggregated, query-efficient overview."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import Session

from app.api.common import IOC_STATUSES, IOC_TYPES, SEVERITIES, connector_registry, iso, utcnow
from app.db import get_db
from app.models import IOC, ConnectorRow, DwAsset, DwFinding, OutputRow, Sighting, User
from app.security import require_user

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])
REMOVED_STATUSES = ("expired", "allowlisted", "false_positive", "revoked")


def _category(kind: str) -> str:
    """feed | enrichment | darkweb — the UI shows look-up services as 'on demand', not 'not run yet'."""
    cls = connector_registry().get(kind)
    return cls.meta().get("category", "unknown") if cls else "unknown"


def connector_ioc_counts(db: Session) -> dict[int, int]:
    rows = db.execute(select(Sighting.connector_id, func.count()).group_by(Sighting.connector_id))
    return {cid: n for cid, n in rows}


@router.get("")
def dashboard(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    now = utcnow()
    day_ago = now - timedelta(hours=24)
    eff = func.coalesce(IOC.severity_override, IOC.severity)
    active = IOC.status == "active"

    by_status = {s: 0 for s in IOC_STATUSES}
    for st, n in db.execute(select(IOC.status, func.count()).group_by(IOC.status)):
        by_status[st] = n
    by_severity = {s: 0 for s in SEVERITIES}
    for sev, n in db.execute(select(eff, func.count()).where(active).group_by(eff)):
        by_severity[sev] = n
    by_type = {t: 0 for t in IOC_TYPES}
    for t, n in db.execute(select(IOC.type, func.count()).where(active).group_by(IOC.type)):
        by_type[t] = n

    counts = db.execute(select(
        func.count().filter(IOC.created_at >= day_ago),
        func.count().filter(IOC.status == "expired", IOC.status_changed_at >= day_ago),
        func.count().filter(IOC.status.in_(REMOVED_STATUSES), IOC.status_changed_at >= day_ago),
        func.count().filter(active, IOC.source_count >= 2),
    )).one()

    cat = func.unnest(IOC.categories).label("cat")
    sub = select(cat).where(active).subquery()
    categories = [{"name": c, "count": n} for c, n in db.execute(
        select(sub.c.cat, func.count()).group_by(sub.c.cat).order_by(func.count().desc()).limit(10)
    )]

    start = (now - timedelta(days=13)).date()
    day = cast(func.timezone("UTC", IOC.created_at), Date)
    per_day = {d: n for d, n in db.execute(
        select(day, func.count()).where(IOC.created_at >= start).group_by(day)
    )}
    rday = cast(func.timezone("UTC", IOC.status_changed_at), Date)
    removed_per_day = {d: n for d, n in db.execute(
        select(rday, func.count())
        .where(IOC.status.in_(REMOVED_STATUSES), IOC.status_changed_at >= start).group_by(rday)
    )}
    series = [{"date": (start + timedelta(days=i)).isoformat(),
               "new": per_day.get(start + timedelta(days=i), 0),
               "removed": removed_per_day.get(start + timedelta(days=i), 0)} for i in range(14)]

    ioc_counts = connector_ioc_counts(db)
    sources = [{
        "id": c.id, "name": c.name, "kind": c.kind, "enabled": c.enabled,
        "category": _category(c.kind),
        "last_status": c.last_status, "last_run_at": iso(c.last_run_at),
        "last_count": c.last_count, "ioc_count": ioc_counts.get(c.id, 0), "last_error": c.last_error,
    } for c in db.scalars(select(ConnectorRow).order_by(ConnectorRow.name))]
    outputs = [{
        "id": o.id, "name": o.name, "kind": o.kind, "enabled": o.enabled,
        "last_status": o.last_status, "last_sync_at": iso(o.last_sync_at),
        "last_count": o.last_count, "last_error": o.last_error,
    } for o in db.scalars(select(OutputRow).order_by(OutputRow.name))]

    dw_new = db.scalar(select(func.count()).select_from(DwFinding).where(DwFinding.status == "new"))
    dw_assets = db.scalar(select(func.count()).select_from(DwAsset).where(DwAsset.enabled.is_(True)))

    return {
        "totals": {"active": by_status["active"], "by_severity": by_severity, "by_type": by_type,
                   "by_status": by_status},
        "new_24h": counts[0], "expired_24h": counts[1], "removed_24h": counts[2],
        "multi_source": counts[3],
        "sources": sources, "outputs": outputs, "categories": categories, "series": series,
        "darkweb": {"new_findings": dw_new, "assets": dw_assets},
        "generated_at": iso(now),
    }

