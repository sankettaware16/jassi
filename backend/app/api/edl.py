"""EDL tokens (admin API) and the token-authenticated firewall pull lists."""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.common import IOC_TYPES, SEVERITIES, iso, utcnow
from app.audit import audit
from app.config import get_config
from app.db import get_db
from app.models import EdlToken, User
from app.security import hash_token, require_admin, require_user

tokens_router = APIRouter(prefix="/api/edl-tokens", tags=["edl"])
edl_router = APIRouter(prefix="/edl", tags=["edl"])


class TokenCreate(BaseModel):
    name: str


def token_out(t: EdlToken) -> dict:
    return {"id": t.id, "name": t.name, "created_at": iso(t.created_at), "last_used_at": iso(t.last_used_at)}


@tokens_router.get("")
def list_tokens(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    rows = db.scalars(select(EdlToken).order_by(EdlToken.id)).all()
    return {"items": [token_out(t) for t in rows], "total": len(rows)}


@tokens_router.post("", status_code=201)
def create_token(body: TokenCreate, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    name = body.name.strip()
    if not 1 <= len(name) <= 128:
        raise HTTPException(422, "name must be 1-128 characters")
    token = secrets.token_urlsafe(32)
    t = EdlToken(name=name, token_hash=hash_token(token))
    db.add(t)
    db.flush()
    audit(db, user.username, "edl_token.create", f"edl_token:{t.id}", {"name": name})
    db.commit()
    base = get_config().app_base_url.rstrip("/")
    return {**token_out(t), "token": token,
            "urls": {ty: f"{base}/edl/{token}/{ty}.txt" for ty in IOC_TYPES},
            "removed_urls": {ty: f"{base}/edl/{token}/removed/{ty}.txt" for ty in IOC_TYPES}}


@tokens_router.delete("/{token_id}")
def delete_token(token_id: int, db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    t = db.get(EdlToken, token_id)
    if not t:
        raise HTTPException(404, "Token not found")
    audit(db, user.username, "edl_token.delete", f"edl_token:{t.id}", {"name": t.name})
    db.delete(t)
    db.commit()
    return {"ok": True}


def _auth(db: Session, token: str, ioc_type: str) -> None:
    if ioc_type not in IOC_TYPES:
        raise HTTPException(404, "Unknown list type")
    t = db.scalar(select(EdlToken).where(EdlToken.token_hash == hash_token(token)))
    if not t:
        raise HTTPException(401, "Invalid token")
    t.last_used_at = utcnow()
    db.commit()


def _text(lines: list[str] | str) -> PlainTextResponse:
    body = lines if isinstance(lines, str) else "\n".join(lines) + ("\n" if lines else "")
    return PlainTextResponse(body, headers={"Cache-Control": "no-store"})


@edl_router.get("/{token}/{ioc_type}.txt", response_class=PlainTextResponse)
def edl_block_list(token: str, ioc_type: str, min_severity: str = "high",
                   limit: int = Query(0, ge=0, le=5_000_000), db: Session = Depends(get_db)):
    _auth(db, token, ioc_type)
    if min_severity not in SEVERITIES:
        raise HTTPException(422, f"min_severity must be one of {', '.join(SEVERITIES)}")
    from app.outputs.edl import edl_list
    return _text(edl_list(db, ioc_type, min_severity=min_severity, limit=limit))


@edl_router.get("/{token}/removed/{ioc_type}.txt", response_class=PlainTextResponse)
def edl_removed_list(token: str, ioc_type: str, since_hours: int = Query(24, ge=1, le=2160),
                     db: Session = Depends(get_db)):
    _auth(db, token, ioc_type)
    from app.outputs.edl import edl_removed
    return _text(edl_removed(db, ioc_type, since_hours=since_hours))
