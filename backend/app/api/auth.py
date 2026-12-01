"""First-run setup, login/logout/me, and user management."""
from __future__ import annotations

import logging
import re
import threading
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.common import VERSION, iso, utcnow
from app.audit import audit
from app.config import get_config
from app.db import get_db
from app.models import AuditLog, User
from app.security import (
    SESSION_COOKIE, SESSION_MAX_AGE, hash_password, make_session_token, require_admin,
    require_user, verify_password,
)

log = logging.getLogger(__name__)
setup_router = APIRouter(prefix="/api/setup", tags=["setup"])
auth_router = APIRouter(prefix="/api/auth", tags=["auth"])
users_router = APIRouter(prefix="/api/users", tags=["users"])

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,64}$")
MIN_PASSWORD = 10
LOGIN_MAX_FAILS = 10
LOGIN_WINDOW = 300.0
_fails_lock = threading.Lock()
_reset_at: datetime | None = None
# Verified when the username does not exist, so both paths cost one argon2 check (no user enumeration by timing).
_DUMMY_HASH = hash_password("jassi-dummy-password-for-timing")


class Credentials(BaseModel):
    username: str
    password: str


class NewUser(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


def require_csrf(request: Request) -> None:
    if request.headers.get("x-requested-with") != "jassi":
        raise HTTPException(403, "Missing X-Requested-With header")


def _validate_new(username: str, password: str) -> str:
    username = username.strip()
    if not USERNAME_RE.match(username):
        raise HTTPException(422, "Username must be 3-64 characters: letters, digits, _ . @ -")
    if len(password) < MIN_PASSWORD:
        raise HTTPException(422, f"Password must be at least {MIN_PASSWORD} characters")
    if len(password) > 256:
        raise HTTPException(422, "Password is too long")
    return username


def set_session_cookie(response: Response, user: User) -> None:
    response.set_cookie(
        SESSION_COOKIE, make_session_token(user), max_age=SESSION_MAX_AGE, httponly=True,
        samesite="lax", secure=get_config().cookie_secure, path="/",
    )


def user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "role": u.role,
            "created_at": iso(u.created_at), "last_login_at": iso(u.last_login_at)}


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _rate_limited(db: Session, ip: str) -> bool:
    """Failed sign-ins per IP in the last LOGIN_WINDOW seconds, counted from the audit log so the
    limit holds across uvicorn workers and restarts."""
    since = utcnow() - timedelta(seconds=LOGIN_WINDOW)
    with _fails_lock:
        if _reset_at is not None and _reset_at > since:
            since = _reset_at
    n = db.scalar(select(func.count()).select_from(AuditLog).where(
        AuditLog.action == "auth.login_failed", AuditLog.at >= since, AuditLog.detail["ip"].astext == ip))
    return (n or 0) >= LOGIN_MAX_FAILS


def reset_rate_limit() -> None:
    """Forget earlier failed sign-ins in this process (tests)."""
    global _reset_at
    with _fails_lock:
        _reset_at = utcnow()


# --- setup ------------------------------------------------------------------------------
@setup_router.get("/status")
def setup_status(db: Session = Depends(get_db)) -> dict:
    n = db.scalar(select(func.count()).select_from(User))
    return {"needs_setup": n == 0, "version": VERSION}


@setup_router.post("", dependencies=[Depends(require_csrf)])
def do_setup(body: Credentials, response: Response, db: Session = Depends(get_db)) -> dict:
    username = _validate_new(body.username, body.password)
    db.execute(text("SELECT pg_advisory_xact_lock(4242003)"))  # 4242001 schema, 4242002 worker scheduler
    if db.scalar(select(func.count()).select_from(User)):
        raise HTTPException(409, "Setup has already been completed")
    user = User(username=username, password_hash=hash_password(body.password), role="admin",
                last_login_at=utcnow())
    db.add(user)
    db.flush()
    audit(db, username, "setup.admin_created", f"user:{user.id}")
    db.commit()
    try:
        from app.jobs import seed_defaults
    except ImportError:
        seed_defaults = None
    if seed_defaults is not None:
        try:
            seed_defaults(db)
            db.commit()
        except Exception:
            db.rollback()
            log.exception("seeding default connectors failed")
    set_session_cookie(response, user)
    return {"id": user.id, "username": user.username, "role": user.role}


# --- auth -------------------------------------------------------------------------------
@auth_router.post("/login", dependencies=[Depends(require_csrf)])
def login(body: Credentials, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    ip = _client_ip(request)
    if _rate_limited(db, ip):
        raise HTTPException(429, "Too many failed sign-in attempts. Try again in a few minutes.")
    user = db.scalar(select(User).where(User.username == body.username.strip()))
    if not user:
        verify_password(body.password, _DUMMY_HASH)
    if not user or not verify_password(body.password, user.password_hash):
        audit(db, body.username.strip()[:64] or "?", "auth.login_failed", None, {"ip": ip})
        db.commit()
        raise HTTPException(401, "Invalid username or password")
    user.last_login_at = utcnow()
    audit(db, user.username, "auth.login", f"user:{user.id}", {"ip": ip})
    db.commit()
    set_session_cookie(response, user)
    return {"id": user.id, "username": user.username, "role": user.role}


@auth_router.post("/logout", dependencies=[Depends(require_csrf)])
def logout(response: Response) -> dict:
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@auth_router.get("/me")
def me(user: User = Depends(require_user)) -> dict:
    return {"id": user.id, "username": user.username, "role": user.role}


# --- users ------------------------------------------------------------------------------
@users_router.get("")
def list_users(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> dict:
    rows = db.scalars(select(User).order_by(User.id)).all()
    return {"items": [user_out(u) for u in rows], "total": len(rows)}


@users_router.post("", status_code=201)
def create_user(body: NewUser, db: Session = Depends(get_db), admin: User = Depends(require_admin)) -> dict:
    username = _validate_new(body.username, body.password)
    if body.role not in ("admin", "analyst"):
        raise HTTPException(422, "role must be admin or analyst")
    if db.scalar(select(User).where(User.username == username)):
        raise HTTPException(409, "A user with that name already exists")
    u = User(username=username, password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    db.flush()
    audit(db, admin.username, "user.create", f"user:{u.id}", {"username": username, "role": body.role})
    db.commit()
    return user_out(u)


@users_router.patch("/me/password")
def change_password(body: PasswordChange, response: Response, db: Session = Depends(get_db),
                    user: User = Depends(require_user)) -> dict:
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    _validate_new(user.username, body.new_password)
    user.password_hash = hash_password(body.new_password)
    audit(db, user.username, "user.password_change", f"user:{user.id}")
    db.commit()
    set_session_cookie(response, user)
    return {"ok": True}


@users_router.delete("/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), admin: User = Depends(require_admin)) -> dict:
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id:
        raise HTTPException(400, "You cannot delete your own account")
    if u.role == "admin":
        admins = db.scalar(select(func.count()).select_from(User).where(User.role == "admin"))
        if admins <= 1:
            raise HTTPException(400, "Cannot delete the last admin")
    db.delete(u)
    audit(db, admin.username, "user.delete", f"user:{user_id}", {"username": u.username})
    db.commit()
    return {"ok": True}
