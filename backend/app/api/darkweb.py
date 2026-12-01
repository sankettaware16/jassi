"""DarkWatch (assets, findings, scans) and notification channels."""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.common import SEVERITIES, check_config, iso, like_escape, page_args, run_row
from app.audit import audit
from app.db import get_db
from app.models import DwAsset, DwFinding, NotifyChannel, Run, User
from app.security import encrypt_secret, require_admin, require_user

dw_router = APIRouter(prefix="/api/darkweb", tags=["darkweb"])
notify_router = APIRouter(prefix="/api/notify", tags=["notify"])

ASSET_KINDS = ("domain", "email", "keyword", "brand", "ip")
FINDING_STATUSES = ("new", "acknowledged", "resolved", "false_positive")
CHANNEL_KINDS = ("slack", "teams", "webhook", "email")
EVENTS = ("darkweb.finding", "ti.critical", "connector.error", "output.error")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class AssetCreate(BaseModel):
    kind: str
    value: str
    enabled: bool = True


class AssetPatch(BaseModel):
    enabled: bool


class FindingPatch(BaseModel):
    status: str


class ChannelCreate(BaseModel):
    kind: str
    name: str
    enabled: bool = True
    config: dict[str, Any] | None = None
    secret: str | None = None
    min_severity: str = "high"
    events: list[str] | None = None


class ChannelPatch(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None
    min_severity: str | None = None
    events: list[str] | None = None


# --- assets -------------------------------------------------------------------------------
def normalize_asset(kind: str, value: str) -> str:
    value = value.strip()
    if kind not in ASSET_KINDS:
        raise HTTPException(422, f"kind must be one of {', '.join(ASSET_KINDS)}")
    if not value or len(value) > 255:
        raise HTTPException(422, "value is required (max 255 characters)")
    if kind == "email":
        if not EMAIL_RE.match(value):
            raise HTTPException(422, f"'{value}' is not a valid email address")
        return value.lower()
    if kind in ("keyword", "brand"):
        from app.darkweb.matching import MIN_TERM_LEN, is_safe_term
        if len(value) < MIN_TERM_LEN:
            raise HTTPException(422, f"{kind} must be at least {MIN_TERM_LEN} characters to avoid noisy matches")
        if not is_safe_term(value):
            raise HTTPException(422, f"'{value}' is too generic to monitor on its own; use a distinctive "
                                     f"name or phrase (e.g. your brand plus product)")
        return value
    from app.iocs.normalize import normalize
    norm = normalize(kind, value)
    if not norm or norm[0] != kind:
        raise HTTPException(422, f"'{value}' is not a valid {kind}")
    return norm[1]


def asset_out(a: DwAsset, findings: int = 0) -> dict:
    return {"id": a.id, "kind": a.kind, "value": a.value, "enabled": a.enabled,
            "created_at": iso(a.created_at), "findings": findings}


@dw_router.get("/assets")
def list_assets(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    counts = dict(db.execute(select(DwFinding.asset_id, func.count()).group_by(DwFinding.asset_id)).all())
    rows = db.scalars(select(DwAsset).order_by(DwAsset.kind, DwAsset.value)).all()
    return {"items": [asset_out(a, counts.get(a.id, 0)) for a in rows], "total": len(rows)}


@dw_router.post("/assets", status_code=201)
def create_asset(body: AssetCreate, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    value = normalize_asset(body.kind, body.value)
    if db.scalar(select(DwAsset).where(DwAsset.kind == body.kind, DwAsset.value == value)):
        raise HTTPException(409, f"{value} is already monitored")
    a = DwAsset(kind=body.kind, value=value, enabled=body.enabled)
    db.add(a)
    db.flush()
    audit(db, user.username, "darkweb.asset_create", f"dw_asset:{a.id}", {"kind": a.kind, "value": value})
    db.commit()
    return asset_out(a)


@dw_router.patch("/assets/{asset_id}")
def patch_asset(asset_id: int, body: AssetPatch, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    a = db.get(DwAsset, asset_id)
    if not a:
        raise HTTPException(404, "Asset not found")
    a.enabled = body.enabled
    audit(db, user.username, "darkweb.asset_update", f"dw_asset:{a.id}", {"enabled": body.enabled})
    db.commit()
    return asset_out(a)


@dw_router.delete("/assets/{asset_id}")
def delete_asset(asset_id: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    a = db.get(DwAsset, asset_id)
    if not a:
        raise HTTPException(404, "Asset not found")
    audit(db, user.username, "darkweb.asset_delete", f"dw_asset:{a.id}", {"kind": a.kind, "value": a.value})
    db.delete(a)
    db.commit()
    return {"ok": True}


# --- findings -----------------------------------------------------------------------------
def finding_out(f: DwFinding, asset: DwAsset | None) -> dict:
    return {
        "id": f.id, "asset_id": f.asset_id, "asset_value": asset.value if asset else None,
        "asset_kind": asset.kind if asset else None, "source": f.source, "title": f.title,
        "url": f.url, "severity": f.severity, "data": f.data or {}, "status": f.status,
        "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen), "notified_at": iso(f.notified_at),
    }


@dw_router.get("/findings")
def list_findings(status: str | None = None, severity: str | None = None, source: str | None = None,
                  asset_id: int | None = None, q: str | None = None, page: int = 1, page_size: int = 50,
                  db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    stmt = select(DwFinding, DwAsset).outerjoin(DwAsset, DwAsset.id == DwFinding.asset_id)
    if status:
        stmt = stmt.where(DwFinding.status == status)
    if severity:
        stmt = stmt.where(DwFinding.severity == severity)
    if source:
        stmt = stmt.where(DwFinding.source == source)
    if asset_id is not None:
        stmt = stmt.where(DwFinding.asset_id == asset_id)
    if q:
        pat = f"%{like_escape(q.strip())}%"
        stmt = stmt.where(or_(DwFinding.title.ilike(pat, escape="\\"), DwFinding.url.ilike(pat, escape="\\"),
                              DwAsset.value.ilike(pat, escape="\\")))
    offset, limit = page_args(page, page_size)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.execute(stmt.order_by(DwFinding.last_seen.desc(), DwFinding.id.desc()).offset(offset).limit(limit)).all()
    return {"items": [finding_out(f, a) for f, a in rows], "total": total}


@dw_router.patch("/findings/{finding_id}")
def patch_finding(finding_id: int, body: FindingPatch, db: Session = Depends(get_db),
                  user: User = Depends(require_user)) -> dict:
    f = db.get(DwFinding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if body.status not in FINDING_STATUSES:
        raise HTTPException(422, f"status must be one of {', '.join(FINDING_STATUSES)}")
    if body.status != f.status:
        audit(db, user.username, "darkweb.finding_update", f"dw_finding:{f.id}", {"status": [f.status, body.status]})
        f.status = body.status
        db.commit()
    return finding_out(f, db.get(DwAsset, f.asset_id) if f.asset_id else None)


@dw_router.get("/summary")
def summary(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    by_status = {s: 0 for s in FINDING_STATUSES}
    by_status.update(dict(db.execute(select(DwFinding.status, func.count()).group_by(DwFinding.status)).all()))
    by_sev = {s: 0 for s in SEVERITIES}
    by_sev.update(dict(db.execute(select(DwFinding.severity, func.count())
                                  .where(DwFinding.status.in_(("new", "acknowledged")))
                                  .group_by(DwFinding.severity)).all()))
    by_source = [{"source": s, "count": n} for s, n in db.execute(
        select(DwFinding.source, func.count()).group_by(DwFinding.source).order_by(func.count().desc()))]
    latest = db.execute(select(DwFinding, DwAsset).outerjoin(DwAsset, DwAsset.id == DwFinding.asset_id)
                        .order_by(DwFinding.first_seen.desc(), DwFinding.id.desc()).limit(5)).all()
    last = db.scalar(select(Run).where(Run.job == "darkweb").order_by(Run.started_at.desc(), Run.id.desc()).limit(1))
    assets = db.scalar(select(func.count()).select_from(DwAsset))
    return {"assets": assets, "findings_by_status": by_status, "findings_by_severity": by_sev,
            "by_source": by_source, "latest": [finding_out(f, a) for f, a in latest],
            "last_scan": run_row(last, "DarkWatch scan") if last else None}


@dw_router.post("/scan", status_code=202)
def scan(db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    pending = db.scalar(select(Run).where(Run.job == "darkweb", Run.status == "queued"))
    if pending:
        return run_row(pending, "DarkWatch scan")
    r = Run(job="darkweb", ref_id=None, status="queued", stats={"requested_by": user.username})
    db.add(r)
    db.flush()
    audit(db, user.username, "darkweb.scan", None, {"run_id": r.id})
    db.commit()
    return run_row(r, "DarkWatch scan")


# --- notification channels ------------------------------------------------------------------
def _catalog() -> list[dict]:
    try:
        from app.notify import channel_catalog
        return list(channel_catalog())
    except (ImportError, AttributeError):
        return [{"kind": k, "name": k.title(), "fields": []} for k in CHANNEL_KINDS]


def _channel_kinds() -> set[str]:
    return {c["kind"] for c in _catalog()} or set(CHANNEL_KINDS)


def _check_channel(min_severity: str | None, events: list[str] | None, name: str | None) -> None:
    if min_severity is not None and min_severity not in SEVERITIES:
        raise HTTPException(422, f"min_severity must be one of {', '.join(SEVERITIES)}")
    if events is not None:
        bad = [e for e in events if e not in EVENTS]
        if bad:
            raise HTTPException(422, f"Unknown events: {', '.join(bad)}. Allowed: {', '.join(EVENTS)}")
    if name is not None and not 1 <= len(name.strip()) <= 128:
        raise HTTPException(422, "name must be 1-128 characters")


def channel_out(c: NotifyChannel) -> dict:
    return {"id": c.id, "kind": c.kind, "name": c.name, "enabled": c.enabled, "config": c.config or {},
            "has_secret": bool(c.secret_enc), "min_severity": c.min_severity,
            "events": list(c.events or []), "created_at": iso(c.created_at)}


def _channel(db: Session, cid: int) -> NotifyChannel:
    c = db.get(NotifyChannel, cid)
    if not c:
        raise HTTPException(404, "Channel not found")
    return c


@notify_router.get("/catalog")
def catalog(_: User = Depends(require_user)) -> dict:
    items = _catalog()
    return {"items": items, "total": len(items), "events": list(EVENTS)}


@notify_router.get("/channels")
def list_channels(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    rows = db.scalars(select(NotifyChannel).order_by(NotifyChannel.name, NotifyChannel.id)).all()
    return {"items": [channel_out(c) for c in rows], "total": len(rows)}


@notify_router.post("/channels", status_code=201)
def create_channel(body: ChannelCreate, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    if body.kind not in _channel_kinds():
        raise HTTPException(422, f"Unknown channel kind '{body.kind}'")
    _check_channel(body.min_severity, body.events, body.name)
    secret = (body.secret or "").strip() or None
    c = NotifyChannel(kind=body.kind, name=body.name.strip(), enabled=body.enabled,
                      config=check_config(body.config), secret_enc=encrypt_secret(secret),
                      min_severity=body.min_severity,
                      events=body.events if body.events is not None else ["darkweb.finding", "ti.critical", "connector.error"])
    db.add(c)
    db.flush()
    audit(db, user.username, "notify.channel_create", f"notify_channel:{c.id}",
          {"kind": c.kind, "name": c.name, "has_secret": bool(secret)})
    db.commit()
    return channel_out(c)


@notify_router.patch("/channels/{cid}")
def patch_channel(cid: int, body: ChannelPatch, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _channel(db, cid)
    _check_channel(body.min_severity, body.events, body.name)
    sent = body.model_fields_set
    changed: dict = {}
    for f in ("name", "enabled", "min_severity", "events"):
        v = getattr(body, f)
        if f in sent and v is not None:
            v = v.strip() if f == "name" else v
            setattr(c, f, v)
            changed[f] = v
    if "config" in sent and body.config is not None:
        c.config = check_config(body.config)
        changed["config"] = True
    if "secret" in sent and body.secret is not None:
        c.secret_enc = encrypt_secret(body.secret.strip() or None)
        changed["secret"] = "set" if c.secret_enc else "cleared"
    if changed:
        audit(db, user.username, "notify.channel_update", f"notify_channel:{c.id}", changed)
        db.commit()
    return channel_out(c)


@notify_router.delete("/channels/{cid}")
def delete_channel(cid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _channel(db, cid)
    audit(db, user.username, "notify.channel_delete", f"notify_channel:{c.id}", {"name": c.name})
    db.delete(c)
    db.commit()
    return {"ok": True}


@notify_router.post("/channels/{cid}/test")
def test_channel(cid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    c = _channel(db, cid)
    try:
        from app.notify import send_test
    except ImportError:
        return {"ok": False, "message": "Notification module is not available"}
    try:
        ok, msg = send_test(c)
    except Exception as e:
        ok, msg = False, str(e) or e.__class__.__name__
    audit(db, user.username, "notify.channel_test", f"notify_channel:{c.id}", {"ok": bool(ok)})
    db.commit()
    return {"ok": bool(ok), "message": str(msg)[:1000]}

