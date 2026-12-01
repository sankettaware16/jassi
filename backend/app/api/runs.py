"""Job runs history and the audit trail."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import iso, page_args, run_row
from app.db import get_db
from app.models import AuditLog, ConnectorRow, OutputRow, Run, User
from app.security import require_user

runs_router = APIRouter(prefix="/api/runs", tags=["runs"])
audit_router = APIRouter(prefix="/api/audit", tags=["audit"])


@runs_router.get("")
def list_runs(job: str | None = None, ref_id: int | None = None, status: str | None = None,
              page: int = 1, page_size: int = 50, db: Session = Depends(get_db),
              _: User = Depends(require_user)) -> dict:
    stmt = select(Run)
    if job:
        stmt = stmt.where(Run.job == job)
    if ref_id is not None:
        stmt = stmt.where(Run.ref_id == ref_id)
    if status:
        stmt = stmt.where(Run.status == status)
    offset, limit = page_args(page, page_size)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(Run.started_at.desc(), Run.id.desc()).offset(offset).limit(limit)).all()
    cids = {r.ref_id for r in rows if r.job == "connector" and r.ref_id}
    oids = {r.ref_id for r in rows if r.job == "output" and r.ref_id}
    cnames = dict(db.execute(select(ConnectorRow.id, ConnectorRow.name).where(ConnectorRow.id.in_(cids))).all()) if cids else {}
    onames = dict(db.execute(select(OutputRow.id, OutputRow.name).where(OutputRow.id.in_(oids))).all()) if oids else {}

    def name(r: Run) -> str | None:
        if r.job == "connector":
            return cnames.get(r.ref_id)
        if r.job == "output":
            return onames.get(r.ref_id)
        return {"maintenance": "Maintenance", "darkweb": "DarkWatch scan"}.get(r.job)

    return {"items": [run_row(r, name(r)) for r in rows], "total": total}


@audit_router.get("")
def list_audit(actor: str | None = None, action: str | None = None, page: int = 1, page_size: int = 50,
               db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    stmt = select(AuditLog)
    if actor:
        stmt = stmt.where(AuditLog.actor == actor)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action))
    offset, limit = page_args(page, page_size)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(AuditLog.at.desc(), AuditLog.id.desc()).offset(offset).limit(limit))
    return {"items": [{"id": a.id, "at": iso(a.at), "actor": a.actor, "action": a.action,
                       "target": a.target, "detail": a.detail or {}} for a in rows], "total": total}
