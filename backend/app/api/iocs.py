"""Indicators: search, detail, triage, allowlisting and export (CSV / JSON / STIX 2.1)."""
from __future__ import annotations

import csv
import io
import json
import logging
import uuid
from collections.abc import Iterator
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session

from app.api.common import (
    IOC_STATUSES, IOC_TYPES, SEVERITIES, iso, like_escape, page_args, utcnow,
)
from app.audit import audit
from app.db import SessionLocal, get_db
from app.models import IOC, AllowEntry, ConnectorRow, Sighting, User
from app.security import require_admin, require_user

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/iocs", tags=["iocs"])

SORTS = {
    "score": IOC.score.asc(), "-score": IOC.score.desc(),
    "last_seen": IOC.last_seen.asc(), "-last_seen": IOC.last_seen.desc(),
    "first_seen": IOC.first_seen.asc(), "-first_seen": IOC.first_seen.desc(),
    "source_count": IOC.source_count.asc(), "-source_count": IOC.source_count.desc(),
}
PATCH_STATUSES = ("active", "false_positive", "revoked")
STIX_NS = uuid.UUID("6f1c2a52-7d1e-4c55-9f61-0a1e5e1b7a11")
EFFECTIVE = func.coalesce(IOC.severity_override, IOC.severity)


class IocFilters:
    """Query-string filters shared by list and export."""

    def __init__(
        self,
        q: str | None = None,
        type: str | None = None,
        severity: str | None = None,
        status: str | None = "active",
        source: int | None = None,
        category: str | None = None,
        min_score: int | None = Query(None, ge=0, le=100),
        min_sources: int | None = Query(None, ge=1, le=50),
        new_hours: int | None = Query(None, ge=1, le=24 * 365),
        sort: str = "-score",
    ):
        if type and type not in IOC_TYPES:
            raise HTTPException(422, f"type must be one of {', '.join(IOC_TYPES)}")
        if severity and severity not in SEVERITIES:
            raise HTTPException(422, f"severity must be one of {', '.join(SEVERITIES)}")
        if status and status not in (*IOC_STATUSES, "all"):
            raise HTTPException(422, f"status must be one of {', '.join(IOC_STATUSES)} or all")
        if sort not in SORTS:
            raise HTTPException(422, f"sort must be one of {', '.join(SORTS)}")
        self.q, self.type, self.severity, self.status = (q or "").strip(), type, severity, status
        self.source, self.category, self.min_score, self.sort = source, category, min_score, sort
        self.min_sources, self.new_hours = min_sources, new_hours

    def apply(self, stmt):
        if self.q:
            stmt = stmt.where(IOC.value.ilike(f"%{like_escape(self.q.lower())}%", escape="\\"))
        if self.type:
            stmt = stmt.where(IOC.type == self.type)
        if self.severity:
            stmt = stmt.where(EFFECTIVE == self.severity)
        if self.status and self.status != "all":
            stmt = stmt.where(IOC.status == self.status)
        if self.source is not None:
            stmt = stmt.where(exists().where(Sighting.ioc_id == IOC.id, Sighting.connector_id == self.source))
        if self.category:
            stmt = stmt.where(IOC.categories.contains([self.category]))
        if self.min_score is not None:
            stmt = stmt.where(IOC.score >= self.min_score)
        if self.min_sources is not None:
            stmt = stmt.where(IOC.source_count >= self.min_sources)
        if self.new_hours is not None:
            stmt = stmt.where(IOC.first_seen >= func.now() - timedelta(hours=self.new_hours))
        return stmt

    def ordered(self, stmt):
        return stmt.order_by(SORTS[self.sort], IOC.id.desc())


class IocPatch(BaseModel):
    severity_override: str | None = None
    status: str | None = None
    note: str | None = None


class AllowBody(BaseModel):
    reason: str | None = None


def ioc_item(i: IOC) -> dict:
    return {
        "id": i.id, "type": i.type, "value": i.value, "score": i.score,
        "severity": i.effective_severity, "computed_severity": i.severity, "status": i.status,
        "source_count": i.source_count, "categories": list(i.categories or []),
        "tags": list(i.tags or []), "first_seen": iso(i.first_seen), "last_seen": iso(i.last_seen),
        "expires_at": iso(i.expires_at), "updated_at": iso(i.updated_at),
    }


def ioc_detail(db: Session, i: IOC) -> dict:
    out = ioc_item(i)
    rows = db.execute(
        select(Sighting, ConnectorRow.name, ConnectorRow.kind)
        .join(ConnectorRow, ConnectorRow.id == Sighting.connector_id)
        .where(Sighting.ioc_id == i.id).order_by(Sighting.last_seen.desc())
    ).all()
    out.update({
        "score_breakdown": i.score_breakdown or {}, "note": i.note,
        "severity_override": i.severity_override, "status_changed_at": iso(i.status_changed_at),
        "created_at": iso(i.created_at),
        "sightings": [{
            "connector_id": s.connector_id, "connector_name": name, "connector_kind": kind,
            "first_seen": iso(s.first_seen), "last_seen": iso(s.last_seen),
            "confidence": s.confidence, "categories": list(s.categories or []), "ref": s.ref,
        } for s, name, kind in rows],
    })
    return out


def rescore_ids(db: Session, ids: list[int]) -> None:
    try:
        from app.iocs.scoring import rescore
    except ImportError:
        return
    try:
        rescore(db, ids)
    except Exception:
        log.exception("rescore failed for %s", ids)


@router.get("")
def list_iocs(
    f: IocFilters = Depends(),
    page: int = 1,
    page_size: int = 50,
    db: Session = Depends(get_db),
    _: User = Depends(require_user),
) -> dict:
    offset, limit = page_args(page, page_size)
    total = db.scalar(f.apply(select(func.count()).select_from(IOC)))
    rows = db.scalars(f.ordered(f.apply(select(IOC))).offset(offset).limit(limit)).all()
    return {"items": [ioc_item(i) for i in rows], "total": total, "page": max(1, page),
            "page_size": limit}


# --- export (declared before /{ioc_id}) ---------------------------------------------------
def _stix_pattern(i: IOC) -> str:
    v = i.value.replace("\\", "\\\\").replace("'", "\\'")
    if i.type in ("ip", "cidr"):
        obj = "ipv6-addr" if ":" in i.value else "ipv4-addr"
    elif i.type == "domain":
        obj = "domain-name"
    else:
        obj = "url"
    return f"[{obj}:value = '{v}']"


def _stix_indicator(i: IOC, identity: str) -> dict:
    sev = i.effective_severity
    return {
        "type": "indicator", "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(STIX_NS, f'{i.type}:{i.value}')}",
        "created_by_ref": identity,
        "created": iso(i.created_at or i.first_seen), "modified": iso(i.updated_at or i.last_seen),
        "name": f"{i.type} {i.value}",
        "description": f"Jassi {sev} ({i.score}/100), {i.source_count} source(s)",
        "indicator_types": ["malicious-activity"],
        "pattern": _stix_pattern(i), "pattern_type": "stix", "pattern_version": "2.1",
        "valid_from": iso(i.first_seen),
        **({"valid_until": iso(i.expires_at)} if i.expires_at and i.expires_at > i.first_seen else {}),
        "confidence": int(i.score), "labels": [sev, *list(i.categories or [])],
        "x_jassi_severity": sev, "x_jassi_status": i.status, "x_jassi_source_count": i.source_count,
    }


def _iter_rows(f: IocFilters, limit: int | None) -> Iterator[IOC]:
    db = SessionLocal()
    try:
        stmt = f.ordered(f.apply(select(IOC)))
        if limit:
            stmt = stmt.limit(limit)
        yield from db.scalars(stmt.execution_options(yield_per=2000))
    finally:
        db.close()


def _csv_stream(rows: Iterator[IOC]) -> Iterator[str]:
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["type", "value", "score", "severity", "status", "source_count", "categories",
            "first_seen", "last_seen", "expires_at"]
    w.writerow(cols)
    for n, i in enumerate(rows):
        w.writerow([i.type, i.value, i.score, i.effective_severity, i.status, i.source_count,
                    ";".join(i.categories or []), iso(i.first_seen), iso(i.last_seen), iso(i.expires_at)])
        if n % 500 == 0:
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    yield buf.getvalue()


def _json_stream(rows: Iterator[IOC]) -> Iterator[str]:
    yield '{"items": ['
    for n, i in enumerate(rows):
        yield ("," if n else "") + json.dumps(ioc_item(i))
    yield "]}"


def _stix_stream(rows: Iterator[IOC]) -> Iterator[str]:
    identity = {
        "type": "identity", "spec_version": "2.1",
        "id": f"identity--{uuid.uuid5(STIX_NS, 'jassi')}", "created": "2026-01-01T00:00:00Z",
        "modified": "2026-01-01T00:00:00Z", "name": "Jassi Threat Intel Pipeline",
        "identity_class": "system",
    }
    yield json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}"})[:-1] + ', "objects": ['
    yield json.dumps(identity)
    for i in rows:
        yield "," + json.dumps(_stix_indicator(i, identity["id"]))
    yield "]}"


@router.get("/export")
def export_iocs(
    format: str = "csv",
    limit: int | None = Query(None, ge=1, le=5_000_000),
    f: IocFilters = Depends(),
    db: Session = Depends(get_db),
    user: User = Depends(require_user),
):
    if format not in ("csv", "json", "stix"):
        raise HTTPException(422, "format must be csv, json or stix")
    audit(db, user.username, "ioc.export", None, {"format": format, "type": f.type, "status": f.status,
                                                  "severity": f.severity})
    db.commit()
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    rows = _iter_rows(f, limit)
    if format == "csv":
        body, media, ext = _csv_stream(rows), "text/csv", "csv"
    elif format == "json":
        body, media, ext = _json_stream(rows), "application/json", "json"
    else:
        body, media, ext = _stix_stream(rows), "application/stix+json;version=2.1", "stix.json"
    return StreamingResponse(body, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="jassi-iocs-{stamp}.{ext}"'})


@router.get("/{ioc_id}")
def get_ioc(ioc_id: int, db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    i = db.get(IOC, ioc_id)
    if not i:
        raise HTTPException(404, "Indicator not found")
    return ioc_detail(db, i)


@router.patch("/{ioc_id}")
def patch_ioc(ioc_id: int, body: IocPatch, db: Session = Depends(get_db), user: User = Depends(require_user)) -> dict:
    i = db.get(IOC, ioc_id)
    if not i:
        raise HTTPException(404, "Indicator not found")
    sent = body.model_fields_set
    changes: dict = {}
    now = utcnow()
    if "severity_override" in sent:
        if body.severity_override is not None and body.severity_override not in SEVERITIES:
            raise HTTPException(422, f"severity_override must be one of {', '.join(SEVERITIES)} or null")
        if body.severity_override != i.severity_override:
            changes["severity_override"] = [i.severity_override, body.severity_override]
            i.severity_override = body.severity_override
    if "status" in sent and body.status is not None:
        if body.status not in PATCH_STATUSES:
            raise HTTPException(422, f"status must be one of {', '.join(PATCH_STATUSES)}")
        if body.status != i.status:
            changes["status"] = [i.status, body.status]
            i.status = body.status
            i.status_changed_at = now
    if "note" in sent:
        note = (body.note or "").strip()[:4000] or None
        if note != i.note:
            changes["note"] = True
            i.note = note
    if changes:
        i.updated_at = now
        audit(db, user.username, "ioc.update", f"ioc:{i.type}:{i.value}", changes)
        db.flush()
        rescore_ids(db, [i.id])
        db.commit()
        db.refresh(i)
    return ioc_detail(db, i)


@router.post("/{ioc_id}/allowlist")
def allowlist_ioc(ioc_id: int, body: AllowBody | None = None, db: Session = Depends(get_db),
                  user: User = Depends(require_admin)) -> dict:
    i = db.get(IOC, ioc_id)
    if not i:
        raise HTTPException(404, "Indicator not found")
    reason = ((body.reason if body else None) or "").strip()[:1000] or None
    entry = db.scalar(select(AllowEntry).where(AllowEntry.type == i.type, AllowEntry.value == i.value))
    if entry is None:
        entry = AllowEntry(type=i.type, value=i.value, reason=reason, created_by=user.username)
        db.add(entry)
    now = utcnow()
    if i.status != "allowlisted":
        i.status = "allowlisted"
        i.status_changed_at = now
        i.updated_at = now
    audit(db, user.username, "ioc.allowlist", f"ioc:{i.type}:{i.value}", {"reason": reason})
    db.commit()
    return ioc_detail(db, i)
