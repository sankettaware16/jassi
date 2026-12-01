"""Output (SIEM / webhook / syslog) catalog, CRUD, tests and sync requests."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import SEVERITIES, check_config, iso, output_registry, run_plugin_test, run_row
from app.audit import audit
from app.db import get_db
from app.models import OutputRow, Run, User
from app.security import decrypt_secret, encrypt_secret, require_admin, require_user

router = APIRouter(prefix="/api/outputs", tags=["outputs"])


class OutputCreate(BaseModel):
    kind: str
    name: str | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None
    min_severity: str = "medium"
    schedule_minutes: int = 5
    enabled: bool = True


class OutputPatch(BaseModel):
    name: str | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None
    min_severity: str | None = None
    schedule_minutes: int | None = None
    enabled: bool | None = None


class OutputTestNew(BaseModel):
    kind: str
    config: dict[str, Any] | None = None
    secret: str | None = None


def _cls(kind: str):
    cls = output_registry().get(kind)
    if cls is None:
        raise HTTPException(422, f"Unknown output kind '{kind}'")
    return cls


def _meta(kind: str) -> dict:
    cls = output_registry().get(kind)
    return cls.meta() if cls else {"kind": kind, "name": kind, "fields": []}


def _check(min_severity: str | None = None, schedule: int | None = None, name: str | None = None) -> None:
    if min_severity is not None and min_severity not in SEVERITIES:
        raise HTTPException(422, f"min_severity must be one of {', '.join(SEVERITIES)}")
    if schedule is not None and not 1 <= schedule <= 1440:
        raise HTTPException(422, "schedule_minutes must be between 1 and 1440")
    if name is not None and not 1 <= len(name.strip()) <= 128:
        raise HTTPException(422, "name must be 1-128 characters")


def output_out(o: OutputRow) -> dict:
    return {
        "id": o.id, "kind": o.kind, "name": o.name, "enabled": o.enabled,
        "config": {k: v for k, v in (o.config or {}).items() if not k.startswith("_")},
        "has_secret": bool(o.secret_enc), "min_severity": o.min_severity,
        "schedule_minutes": o.schedule_minutes, "last_sync_at": iso(o.last_sync_at),
        "last_status": o.last_status, "last_error": o.last_error, "last_count": o.last_count,
        "created_at": iso(o.created_at), "meta": _meta(o.kind),
    }


def _get(db: Session, oid: int) -> OutputRow:
    o = db.get(OutputRow, oid)
    if not o:
        raise HTTPException(404, "Output not found")
    return o


@router.get("/catalog")
def catalog(_: User = Depends(require_user)) -> dict:
    items = sorted((c.meta() for c in output_registry().values()), key=lambda m: m["name"].lower())
    return {"items": items, "total": len(items)}


@router.get("")
def list_outputs(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    rows = db.scalars(select(OutputRow).order_by(OutputRow.name, OutputRow.id)).all()
    return {"items": [output_out(o) for o in rows], "total": len(rows)}


@router.post("", status_code=201)
def create_output(body: OutputCreate, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    cls = _cls(body.kind)
    name = (body.name or cls.name).strip()
    _check(body.min_severity, body.schedule_minutes, name)
    secret = (body.secret or "").strip() or None
    o = OutputRow(kind=body.kind, name=name, enabled=body.enabled, config=check_config(body.config),
                  secret_enc=encrypt_secret(secret), min_severity=body.min_severity,
                  schedule_minutes=body.schedule_minutes, last_status="never", last_count=0)
    db.add(o)
    db.flush()
    audit(db, user.username, "output.create", f"output:{o.id}",
          {"kind": o.kind, "name": o.name, "config": o.config, "has_secret": bool(secret)})
    db.commit()
    return output_out(o)


@router.post("/test-new")
def test_new(body: OutputTestNew, _: User = Depends(require_admin)) -> dict:
    return run_plugin_test(_cls(body.kind), check_config(body.config), (body.secret or "").strip() or None)


@router.get("/{oid}")
def get_output(oid: int, db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    return output_out(_get(db, oid))


@router.patch("/{oid}")
def patch_output(oid: int, body: OutputPatch, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    o = _get(db, oid)
    sent = body.model_fields_set
    _check(body.min_severity, body.schedule_minutes, body.name)
    changed: dict = {}
    for f in ("name", "min_severity", "schedule_minutes", "enabled"):
        v = getattr(body, f)
        if f in sent and v is not None:
            v = v.strip() if isinstance(v, str) and f == "name" else v
            setattr(o, f, v)
            changed[f] = v
    if "config" in sent and body.config is not None:
        internal = {k: v for k, v in (o.config or {}).items() if k.startswith("_")}  # sync state
        o.config = {**check_config(body.config), **internal}
        changed["config"] = {k: v for k, v in o.config.items() if not k.startswith("_")}
    if "secret" in sent and body.secret is not None:
        o.secret_enc = encrypt_secret(body.secret.strip() or None)
        changed["secret"] = "set" if o.secret_enc else "cleared"
    if changed:
        audit(db, user.username, "output.update", f"output:{o.id}", changed)
        db.commit()
        if "min_severity" in changed and o.enabled:
            _queue(db, o, user, full=True)  # selection changed: re-push so the destination matches
    return output_out(o)


@router.delete("/{oid}")
def delete_output(oid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    o = _get(db, oid)
    audit(db, user.username, "output.delete", f"output:{o.id}", {"kind": o.kind, "name": o.name})
    db.delete(o)
    db.commit()
    return {"ok": True}


@router.post("/{oid}/test")
def test_output(oid: int, db: Session = Depends(get_db), _: User = Depends(require_admin)) -> dict:
    o = _get(db, oid)
    cls = _cls(o.kind)
    config, secret = dict(o.config or {}), decrypt_secret(o.secret_enc)
    db.close()
    return run_plugin_test(cls, config, secret)


def _queue(db: Session, o: OutputRow, user: User, full: bool) -> dict:
    pending = db.scalar(select(Run).where(Run.job == "output", Run.ref_id == o.id, Run.status == "queued"))
    if pending and bool((pending.stats or {}).get("full")) == full:
        return run_row(pending, o.name)
    stats = {"requested_by": user.username, **({"full": True} if full else {})}
    r = Run(job="output", ref_id=o.id, status="queued", stats=stats)
    db.add(r)
    db.flush()
    audit(db, user.username, "output.resync" if full else "output.sync", f"output:{o.id}", {"run_id": r.id})
    db.commit()
    return run_row(r, o.name)


@router.post("/{oid}/sync", status_code=202)
def sync_output(oid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    return _queue(db, _get(db, oid), user, full=False)


@router.post("/{oid}/resync", status_code=202)
def resync_output(oid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    return _queue(db, _get(db, oid), user, full=True)


@router.post("/{oid}/kibana")
def setup_kibana(oid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    """One-click Kibana setup: data view + Elastic Security indicator-match rules (docs/ELK.md)."""
    from app.outputs.kibana import install_kibana_assets

    o = _get(db, oid)
    if o.kind != "elasticsearch":
        raise HTTPException(422, "Kibana setup is only available for Elasticsearch destinations")
    config, secret = dict(o.config or {}), decrypt_secret(o.secret_enc)
    if not str(config.get("kibana_url") or "").strip():
        raise HTTPException(422, "Add the Kibana URL to this destination first")
    try:
        result = install_kibana_assets(config, secret)
    except Exception as e:  # never 500 on an operator action; show what went wrong
        result = {"ok": False, "kibana_version": None,
                  "steps": [{"step": "Kibana setup", "ok": False, "message": (str(e) or type(e).__name__)[:500]}]}
    audit(db, user.username, "output.kibana_setup", f"output:{o.id}",
          {"ok": result["ok"], "steps": [{"step": s["step"], "ok": s["ok"]} for s in result["steps"]]})
    db.commit()
    return result
