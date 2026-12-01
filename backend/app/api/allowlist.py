"""Organisation allowlist: indicators that must never be delivered."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import cast, func, or_, select, update
from sqlalchemy.dialects.postgresql import CIDR, INET
from sqlalchemy.orm import Session

from app.api.common import IOC_TYPES, iso, like_escape, page_args, utcnow
from app.audit import audit
from app.db import get_db
from app.models import IOC, AllowEntry, User
from app.security import require_admin, require_user

router = APIRouter(prefix="/api/allowlist", tags=["allowlist"])


class AllowCreate(BaseModel):
    type: str
    value: str
    reason: str | None = None
    expires_at: datetime | None = None


def allow_out(a: AllowEntry) -> dict:
    return {"id": a.id, "type": a.type, "value": a.value, "reason": a.reason,
            "created_by": a.created_by, "created_at": iso(a.created_at), "expires_at": iso(a.expires_at)}


def normalize_entry(type_: str, value: str) -> tuple[str, str]:
    if type_ not in IOC_TYPES:
        raise HTTPException(422, f"type must be one of {', '.join(IOC_TYPES)}")
    value = value.strip()
    if not value or len(value) > 2048:
        raise HTTPException(422, "value is required (max 2048 characters)")
    try:
        from app.iocs.normalize import normalize
    except ImportError:
        normalize = None
    if normalize is not None:
        res = normalize(type_, value)
        if not res:
            raise HTTPException(422, f"'{value}' is not a valid {type_}")
        return res
    try:
        if type_ == "ip":
            return "ip", str(ipaddress.ip_address(value))
        if type_ == "cidr":
            return "cidr", str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        raise HTTPException(422, f"'{value}' is not a valid {type_}")
    return type_, value.lower().rstrip(".") if type_ == "domain" else value


def matching_iocs(type_: str, value: str):
    """SQL condition selecting indicators covered by an allowlist entry."""
    if type_ == "ip":
        return or_(
            (IOC.type == "ip") & (IOC.value == value),
            (IOC.type == "cidr") & (cast(IOC.value, CIDR).op(">>=")(cast(value, INET))),
        )
    if type_ == "cidr":
        net = cast(value, CIDR)
        return or_(
            (IOC.type == "ip") & (cast(IOC.value, INET).op("<<=")(net)),
            (IOC.type == "cidr") & (cast(IOC.value, CIDR).op("<<=")(net)),
        )
    if type_ == "domain":
        host = re.escape(value)
        return or_(
            (IOC.type == "domain") & or_(IOC.value == value,
                                         IOC.value.like(f"%.{like_escape(value)}", escape="\\")),
            (IOC.type == "url") & IOC.value.op("~*")(
                rf"^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#:]*\.)?{host}(:[0-9]+)?([/?#]|$)"),
        )
    return (IOC.type == "url") & (IOC.value == value)


def sweep(db: Session, type_: str, value: str) -> int:
    now = utcnow()
    res = db.execute(
        update(IOC).where(IOC.status == "active", matching_iocs(type_, value))
        .values(status="allowlisted", status_changed_at=now, updated_at=func.greatest(now, func.now()))
        .execution_options(synchronize_session=False)
    )
    return res.rowcount or 0


@router.get("")
def list_allowlist(q: str | None = None, type: str | None = None, page: int = 1, page_size: int = 100,
                   db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    stmt = select(AllowEntry)
    if q:
        stmt = stmt.where(AllowEntry.value.ilike(f"%{like_escape(q.strip())}%", escape="\\"))
    if type:
        stmt = stmt.where(AllowEntry.type == type)
    offset, limit = page_args(page, page_size)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(AllowEntry.created_at.desc(), AllowEntry.id.desc()).offset(offset).limit(limit))
    return {"items": [allow_out(a) for a in rows], "total": total}


@router.post("", status_code=201)
def create_allow(body: AllowCreate, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    type_, value = normalize_entry(body.type, body.value)
    if db.scalar(select(AllowEntry).where(AllowEntry.type == type_, AllowEntry.value == value)):
        raise HTTPException(409, f"{value} is already on the allowlist")
    a = AllowEntry(type=type_, value=value, reason=(body.reason or "").strip()[:1000] or None,
                   created_by=user.username, expires_at=body.expires_at)
    db.add(a)
    db.flush()
    n = sweep(db, type_, value)
    audit(db, user.username, "allowlist.create", f"{type_}:{value}", {"reason": a.reason, "iocs_allowlisted": n})
    db.commit()
    return {**allow_out(a), "iocs_allowlisted": n}


@router.delete("/{entry_id}")
def delete_allow(entry_id: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    a = db.get(AllowEntry, entry_id)
    if not a:
        raise HTTPException(404, "Allowlist entry not found")
    audit(db, user.username, "allowlist.delete", f"{a.type}:{a.value}")
    db.delete(a)
    db.commit()
    return {"ok": True}
