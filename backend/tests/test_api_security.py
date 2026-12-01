"""Security properties of the HTTP API: auth on every route, CSRF, roles, secrets, rate limit, errors."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_secreview")

import re  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

import pytest  # noqa: E402
from fastapi.routing import APIRoute  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select, text  # noqa: E402

from app.api.auth import LOGIN_MAX_FAILS, reset_rate_limit  # noqa: E402
from app.db import Base, SessionLocal, engine, init_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import IOC, AuditLog, ConnectorRow, EdlToken  # noqa: E402

H = {"X-Requested-With": "jassi"}
ADMIN = {"username": "admin", "password": "correct-horse-1"}
ANALYST = {"username": "ana", "password": "analyst-pass-1"}
PUBLIC = {"/api/health", "/api/setup/status", "/api/setup", "/api/auth/login", "/api/auth/logout"}
SECRET = "sk_live_" + "Q7xZ2mN9pL4vR8tK1wY6bH3jD5"  # token-like value that must never come back


def _walk(routes):
    for r in routes:
        if hasattr(r, "original_router"):  # FastAPI >= 0.165 wraps include_router() results
            yield from _walk(r.original_router.routes)
        else:
            yield r


def _api_routes(app):
    for r in _walk(app.routes):
        if isinstance(r, APIRoute) and r.path.startswith("/api/") and "{rest:path}" not in r.path:
            for m in sorted(r.methods - {"HEAD"}):
                yield m, r.path


def _fill(path: str) -> str:
    path = path.replace("{ioc_type}", "ip").replace("{value:path}", "198.51.100.1")
    return re.sub(r"\{[^}]+\}", "1", path)


@pytest.fixture(scope="module")
def client():
    assert engine.url.database.startswith("jassi_"), "tests must run on a jassi_* test database"
    init_db()
    with engine.begin() as conn:
        names = ", ".join(t.name for t in Base.metadata.sorted_tables)
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    reset_rate_limit()
    with TestClient(create_app()) as c:
        yield c
    reset_rate_limit()


def test_every_api_route_requires_auth(client):
    anon = TestClient(client.app)
    routes = list(_api_routes(client.app))
    assert len(routes) > 40
    bad = []
    for method, path in routes:
        if path in PUBLIC:
            continue
        for headers in ({}, H):
            r = anon.request(method, _fill(path), headers=headers, json={})
            if r.status_code != 401:
                bad.append((method, path, r.status_code))
    assert bad == []


def test_setup_once_and_session_cookie_flags(client):
    r = client.post("/api/setup", json=ADMIN)
    assert r.status_code == 403  # CSRF header required even before any user exists
    r = client.post("/api/setup", json=ADMIN, headers=H)
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    other = TestClient(client.app)
    assert other.post("/api/setup", json={"username": "evil", "password": "x" * 12}, headers=H).status_code == 409
    for h in ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"):
        assert h in r.headers
    assert r.headers["cache-control"] == "no-store"


def test_mutations_need_csrf_header(client):
    bad = []
    for method, path in _api_routes(client.app):
        if method == "GET" or path in PUBLIC - {"/api/auth/logout"}:
            continue
        r = client.request(method, _fill(path), json={})
        if r.status_code != 403:
            bad.append((method, path, r.status_code))
    assert bad == []


def test_analyst_cannot_administer(client):
    assert client.post("/api/users", json={**ANALYST, "role": "analyst"}, headers=H).status_code == 201
    with SessionLocal() as db:
        now = datetime.now(timezone.utc)
        db.add(IOC(type="ip", value="198.51.100.9", first_seen=now, last_seen=now, score=90, severity="critical",
                   status="active", source_count=2, categories=[], tags=[]))
        db.commit()
        ioc_id = db.scalar(select(IOC.id).where(IOC.value == "198.51.100.9"))
    ana = TestClient(client.app)
    assert ana.post("/api/auth/login", json=ANALYST, headers=H).status_code == 200
    admin_only = [
        ("POST", "/api/connectors", {"kind": "x"}), ("PATCH", "/api/connectors/1", {}),
        ("DELETE", "/api/connectors/1", None), ("POST", "/api/connectors/1/run", None),
        ("POST", "/api/connectors/test-new", {"kind": "x"}), ("POST", "/api/outputs", {"kind": "x"}),
        ("PATCH", "/api/outputs/1", {}), ("POST", "/api/outputs/1/resync", None),
        ("PUT", "/api/settings", {"retention_days": 1}), ("POST", "/api/allowlist", {"type": "ip", "value": "1.1.1.1"}),
        ("DELETE", "/api/allowlist/1", None), ("POST", f"/api/iocs/{ioc_id}/allowlist", {}),
        ("GET", "/api/users", None), ("POST", "/api/users", {"username": "x2x", "password": "y" * 12}),
        ("DELETE", "/api/users/1", None), ("POST", "/api/edl-tokens", {"name": "x"}),
        ("POST", "/api/notify/channels", {"kind": "slack", "name": "x"}), ("POST", "/api/darkweb/scan", None),
    ]
    got = {(m, p): ana.request(m, p, json=b, headers=H).status_code for m, p, b in admin_only}
    assert {k: v for k, v in got.items() if v != 403} == {}
    with SessionLocal() as db:
        assert db.get(IOC, ioc_id).status == "active"
    # triage stays open to analysts
    assert ana.patch(f"/api/iocs/{ioc_id}", json={"note": "seen"}, headers=H).status_code == 200


def test_secrets_never_returned(client):
    from app.api.common import connector_registry
    kind = next(k for k, c in connector_registry().items() if c.requires_key)
    r = client.post("/api/connectors", json={"kind": kind, "secret": SECRET}, headers=H)
    assert r.status_code == 201 and r.json()["has_secret"] is True
    cid = r.json()["id"]
    assert client.patch(f"/api/connectors/{cid}", json={"secret": SECRET + "2"}, headers=H).status_code == 200
    r = client.post("/api/notify/channels", json={"kind": "slack", "name": "soc", "secret": "https://hooks.slack.com/" + SECRET},
                    headers=H)
    assert r.status_code == 201 and r.json()["has_secret"] is True
    t = client.post("/api/edl-tokens", json={"name": "fw"}, headers=H).json()["token"]
    blob = "".join(client.get(p).text for p in (
        "/api/connectors", f"/api/connectors/{cid}", "/api/outputs", "/api/notify/channels",
        "/api/audit?page_size=500", "/api/runs?page_size=500", "/api/edl-tokens", "/api/settings", "/api/dashboard"))
    assert SECRET not in blob and t not in blob
    with SessionLocal() as db:
        assert SECRET not in (db.get(ConnectorRow, cid).secret_enc or "")
        assert all(row.token_hash != t and len(row.token_hash) == 64 for row in db.scalars(select(EdlToken)))
        assert all(SECRET not in str(a.detail) for a in db.scalars(select(AuditLog)))


def test_edl_wrong_token_rejected(client):
    anon = TestClient(client.app)
    assert anon.get("/edl/not-a-token/ip.txt").status_code == 401
    assert anon.get("/edl/not-a-token/removed/domain.txt").status_code == 401


def test_logout_needs_csrf_header(client):
    assert TestClient(client.app).post("/api/auth/logout").status_code == 403


def test_login_rate_limit_is_shared_via_db(client):
    reset_rate_limit()
    # failures recorded by another worker process live only in the audit log
    with SessionLocal() as db:
        for _ in range(LOGIN_MAX_FAILS):
            db.add(AuditLog(actor="nobody", action="auth.login_failed", detail={"ip": "testclient"}))
        db.commit()
    other = TestClient(client.app)
    assert other.post("/api/auth/login", json=ADMIN, headers=H).status_code == 429
    reset_rate_limit()
    assert other.post("/api/auth/login", json=ADMIN, headers=H).status_code == 200
    for _ in range(LOGIN_MAX_FAILS):
        assert other.post("/api/auth/login", json={"username": "nobody", "password": "x" * 10}, headers=H).status_code == 401
    assert other.post("/api/auth/login", json=ADMIN, headers=H).status_code == 429
    reset_rate_limit()


def test_out_of_range_values_are_422_not_500(client):
    for p in ("/api/iocs/99999999999999999999", "/api/runs?ref_id=99999999999999999999",
              "/api/iocs?page=99999999999999999999"):
        r = client.get(p)
        assert r.status_code == 422, p
        assert "Traceback" not in r.text and r.headers["x-content-type-options"] == "nosniff"
    assert client.get("/api/nope").json() == {"detail": "Not found"}
