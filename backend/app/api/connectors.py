"""Connector (source) catalog, CRUD, tests and manual runs."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.common import (
    RELIABILITIES, check_config, connector_registry, iso, run_plugin_test, run_row,
)
from app.audit import audit
from app.db import get_db
from app.models import ConnectorRow, Run, Sighting, User
from app.security import decrypt_secret, encrypt_secret, require_admin, require_user

router = APIRouter(prefix="/api/connectors", tags=["connectors"])


class ConnectorCreate(BaseModel):
    kind: str
    name: str | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None
    schedule_minutes: int | None = None
    reliability: str | None = None
    enabled: bool = True


class ConnectorPatch(BaseModel):
    name: str | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None
    schedule_minutes: int | None = None
    reliability: str | None = None
    enabled: bool | None = None


class ConnectorTestNew(BaseModel):
    kind: str
    config: dict[str, Any] | None = None
    secret: str | None = None


def _cls(kind: str):
    cls = connector_registry().get(kind)
    if cls is None:
        raise HTTPException(422, f"Unknown connector kind '{kind}'")
    return cls


def _meta(kind: str) -> dict:
    cls = connector_registry().get(kind)
    return cls.meta() if cls else {"kind": kind, "name": kind, "category": "unknown", "fields": []}


def _check_schedule(v: int) -> int:
    if not 1 <= v <= 43200:
        raise HTTPException(422, "schedule_minutes must be between 1 and 43200")
    return v


def _check_reliability(v: str) -> str:
    v = v.upper()
    if v not in RELIABILITIES:
        raise HTTPException(422, "reliability must be one of A, B, C, D, E")
    return v


def _check_name(v: str) -> str:
    v = v.strip()
    if not 1 <= len(v) <= 128:
        raise HTTPException(422, "name must be 1-128 characters")
    return v


def connector_out(c: ConnectorRow, ioc_count: int) -> dict:
    return {
        "id": c.id, "kind": c.kind, "name": c.name, "enabled": c.enabled, "config": c.config or {},
        "has_secret": bool(c.secret_enc), "schedule_minutes": c.schedule_minutes,
        "reliability": c.reliability, "last_run_at": iso(c.last_run_at),
        "last_success_at": iso(c.last_success_at), "last_status": c.last_status,
        "last_error": c.last_error, "last_count": c.last_count, "ioc_count": ioc_count,
        "created_at": iso(c.created_at), "meta": _meta(c.kind),
    }


def _count(db: Session, cid: int) -> int:
    return db.scalar(select(func.count()).select_from(Sighting).where(Sighting.connector_id == cid)) or 0


def _get(db: Session, cid: int) -> ConnectorRow:
    c = db.get(ConnectorRow, cid)
    if not c:
        raise HTTPException(404, "Connector not found")
    return c


@router.get("/catalog")
def catalog(_: User = Depends(require_user)) -> dict:
    items = sorted((c.meta() for c in connector_registry().values()),
                   key=lambda m: (m["category"], m["name"].lower()))
    return {"items": items, "total": len(items)}


@router.get("")
def list_connectors(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    counts = dict(db.execute(select(Sighting.connector_id, func.count()).group_by(Sighting.connector_id)).all())
    rows = db.scalars(select(ConnectorRow).order_by(ConnectorRow.name, ConnectorRow.id)).all()
    return {"items": [connector_out(c, counts.get(c.id, 0)) for c in rows], "total": len(rows)}


@router.post("", status_code=201)
def create_connector(body: ConnectorCreate, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    cls = _cls(body.kind)
    secret = (body.secret or "").strip() or None
    if cls.requires_key and not secret:
        raise HTTPException(422, f"{cls.name} needs an API key")
    c = ConnectorRow(
        kind=body.kind, name=_check_name(body.name or cls.name), enabled=body.enabled,
        config=check_config(body.config), secret_enc=encrypt_secret(secret),
        schedule_minutes=_check_schedule(body.schedule_minutes or cls.default_schedule_minutes),
        reliability=_check_reliability(body.reliability or cls.default_reliability),
        last_status="never", last_count=0,
    )
    db.add(c)
    db.flush()
    audit(db, user.username, "connector.create", f"connector:{c.id}",
          {"kind": c.kind, "name": c.name, "config": c.config, "has_secret": bool(secret)})
    db.commit()
    return connector_out(c, 0)


@router.post("/test-new")
def test_new(body: ConnectorTestNew, _: User = Depends(require_admin)) -> dict:
    cls = _cls(body.kind)
    return run_plugin_test(cls, check_config(body.config), (body.secret or "").strip() or None)


@router.get("/{cid}")
def get_connector(cid: int, db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    c = _get(db, cid)
    return connector_out(c, _count(db, cid))


@router.patch("/{cid}")
def patch_connector(cid: int, body: ConnectorPatch, db: Session = Depends(get_db),
                    user: User = Depends(require_admin)) -> dict:
    c = _get(db, cid)
    sent = body.model_fields_set
    changed: dict = {}
    if "name" in sent and body.name is not None:
        c.name = _check_name(body.name)
        changed["name"] = c.name
    if "config" in sent and body.config is not None:
        c.config = check_config(body.config)
        changed["config"] = c.config
    if "secret" in sent and body.secret is not None:
        c.secret_enc = encrypt_secret(body.secret.strip() or None)
        changed["secret"] = "set" if c.secret_enc else "cleared"
    if "schedule_minutes" in sent and body.schedule_minutes is not None:
        c.schedule_minutes = _check_schedule(body.schedule_minutes)
        changed["schedule_minutes"] = c.schedule_minutes
    if "reliability" in sent and body.reliability is not None:
        c.reliability = _check_reliability(body.reliability)
        changed["reliability"] = c.reliability
    if "enabled" in sent and body.enabled is not None:
        c.enabled = body.enabled
        changed["enabled"] = c.enabled
    if changed:
        audit(db, user.username, "connector.update", f"connector:{c.id}", changed)
        db.commit()
    return connector_out(c, _count(db, cid))


@router.delete("/{cid}")
def delete_connector(cid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _get(db, cid)
    audit(db, user.username, "connector.delete", f"connector:{c.id}", {"kind": c.kind, "name": c.name})
    db.delete(c)
    db.commit()
    return {"ok": True}


@router.post("/{cid}/test")
def test_connector(cid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _get(db, cid)
    cls = _cls(c.kind)
    config, secret = dict(c.config or {}), decrypt_secret(c.secret_enc)
    db.close()
    return run_plugin_test(cls, config, secret)


@router.post("/{cid}/run", status_code=202)
def run_connector(cid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _get(db, cid)
    pending = db.scalar(select(Run).where(Run.job == "connector", Run.ref_id == c.id,
                                          Run.status == "queued"))
    if pending:
        return run_row(pending, c.name)
    r = Run(job="connector", ref_id=c.id, status="queued", stats={"requested_by": user.username})
    db.add(r)
    db.flush()
    audit(db, user.username, "connector.run", f"connector:{c.id}", {"run_id": r.id})
    db.commit()
    return run_row(r, c.name)
