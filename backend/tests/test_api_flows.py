"""HTTP API tests against a dedicated Postgres database (jassi_api)."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_api")

from datetime import datetime, timedelta, timezone  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.api.auth import reset_rate_limit  # noqa: E402
from app.api.common import connector_registry, output_registry  # noqa: E402
from app.connectors.base import Connector  # noqa: E402
from app.db import Base, SessionLocal, engine, init_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import IOC, ConnectorRow, Sighting  # noqa: E402
from app.outputs.base import Output  # noqa: E402

H = {"X-Requested-With": "jassi"}
ADMIN = {"username": "admin", "password": "correct-horse-1"}


class FakeConnector(Connector):
    kind = "fake_feed"
    name = "Fake Feed"
    category = "feed"
    requires_key = True
    ioc_types = ["ip"]
    default_schedule_minutes = 30
    default_reliability = "B"

    def test(self):
        return (self.secret == "good-key", "OK" if self.secret == "good-key" else "bad key")


class FakeOutput(Output):
    kind = "fake_out"
    name = "Fake Out"

    def test(self):
        return True, "reachable"

    def push(self, upserts, deletes):
        return {}


@pytest.fixture(scope="module")
def client():
    assert engine.url.database.startswith("jassi_"), "tests must run on a jassi_* test database"
    init_db()
    with engine.begin() as conn:
        names = ", ".join(t.name for t in Base.metadata.sorted_tables)
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    connector_registry()["fake_feed"] = FakeConnector
    output_registry()["fake_out"] = FakeOutput
    reset_rate_limit()
    with TestClient(create_app()) as c:
        yield c


def test_setup_and_login(client):
    assert client.get("/api/health").json()["db"] == "ok"
    assert client.get("/api/setup/status").json()["needs_setup"] is True
    assert client.post("/api/setup", json={"username": "admin", "password": "short"}, headers=H).status_code == 422
    assert client.post("/api/setup", json=ADMIN).status_code == 403  # CSRF header required
    r = client.post("/api/setup", json=ADMIN, headers=H)
    assert r.status_code == 200, r.text
    assert "jassi_session" in r.cookies or client.cookies.get("jassi_session")
    assert client.get("/api/auth/me").json()["role"] == "admin"
    assert client.post("/api/setup", json=ADMIN, headers=H).status_code == 409
    assert client.get("/api/setup/status").json()["needs_setup"] is False
    client.post("/api/auth/logout", headers=H)
    client.cookies.clear()
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json={**ADMIN, "password": "wrong-password"}, headers=H).status_code == 401
    assert client.post("/api/auth/login", json=ADMIN, headers=H).status_code == 200
    me = client.get("/api/auth/me")
    assert me.status_code == 200 and me.headers["content-security-policy"].startswith("default-src 'self'")


def test_csrf_and_roles(client):
    assert client.post("/api/edl-tokens", json={"name": "x"}).status_code == 403
    r = client.post("/api/users", json={"username": "ana", "password": "analyst-pass-1", "role": "analyst"}, headers=H)
    assert r.status_code == 201
    assert client.get("/api/users").json()["total"] == 2
    analyst = TestClient(client.app)
    assert analyst.post("/api/auth/login", json={"username": "ana", "password": "analyst-pass-1"}, headers=H).status_code == 200
    assert analyst.get("/api/dashboard").status_code == 200
    assert analyst.post("/api/connectors", json={"kind": "fake_feed", "secret": "k"}, headers=H).status_code == 403
    assert analyst.get("/api/users").status_code == 403


def test_login_rate_limit(client):
    other = TestClient(client.app)
    for _ in range(10):
        other.post("/api/auth/login", json={"username": "nobody", "password": "x" * 10}, headers=H)
    assert other.post("/api/auth/login", json=ADMIN, headers=H).status_code == 429
    reset_rate_limit()


def test_connectors_crud_secret_never_returned(client):
    cat = client.get("/api/connectors/catalog").json()
    assert any(m["kind"] == "fake_feed" for m in cat["items"])
    assert client.post("/api/connectors", json={"kind": "fake_feed"}, headers=H).status_code == 422
    assert client.post("/api/connectors", json={"kind": "nope", "secret": "x"}, headers=H).status_code == 422
    r = client.post("/api/connectors", json={"kind": "fake_feed", "secret": "good-key", "config": {"a": 1}}, headers=H)
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["has_secret"] is True and "good-key" not in r.text and "secret_enc" not in c
    assert c["schedule_minutes"] == 30 and c["reliability"] == "B" and c["meta"]["kind"] == "fake_feed"
    cid = c["id"]
    assert client.post(f"/api/connectors/{cid}/test", headers=H).json() == {"ok": True, "message": "OK"}
    assert client.post("/api/connectors/test-new", json={"kind": "fake_feed", "secret": "bad"}, headers=H).json()["ok"] is False
    r = client.patch(f"/api/connectors/{cid}", json={"name": "Renamed", "secret": None}, headers=H)
    assert r.json()["name"] == "Renamed" and r.json()["has_secret"] is True
    assert client.patch(f"/api/connectors/{cid}", json={"secret": ""}, headers=H).json()["has_secret"] is False
    assert client.patch(f"/api/connectors/{cid}", json={"reliability": "Z"}, headers=H).status_code == 422
    run = client.post(f"/api/connectors/{cid}/run", headers=H).json()
    assert run["status"] == "queued" and run["job"] == "connector"
    assert client.post(f"/api/connectors/{cid}/run", headers=H).json()["id"] == run["id"]
    runs = client.get("/api/runs", params={"job": "connector"}).json()
    assert runs["total"] == 1 and runs["items"][0]["ref_name"] == "Renamed"
    listing = client.get("/api/connectors").json()
    assert any(i["id"] == cid for i in listing["items"]) and "good-key" not in str(listing)
    audit = client.get("/api/audit").json()
    assert audit["total"] > 0 and "good-key" not in str(audit)


def test_outputs_crud(client):
    r = client.post("/api/outputs", json={"kind": "fake_out", "secret": "s3cret", "min_severity": "high"}, headers=H)
    assert r.status_code == 201 and r.json()["has_secret"] and "s3cret" not in r.text
    oid = r.json()["id"]
    assert client.post(f"/api/outputs/{oid}/test", headers=H).json()["ok"] is True
    assert client.post(f"/api/outputs/{oid}/resync", headers=H).json()["stats"]["full"] is True
    assert client.patch(f"/api/outputs/{oid}", json={"min_severity": "bogus"}, headers=H).status_code == 422
    assert client.delete(f"/api/outputs/{oid}", headers=H).json() == {"ok": True}


def _seed_iocs() -> list[int]:
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        con = db.query(ConnectorRow).filter_by(kind="fake_feed").one()
        rows = [
            IOC(type="ip", value="203.0.113.10", first_seen=now, last_seen=now, score=90, severity="critical",
                status="active", source_count=2, categories=["c2"], tags=[]),
            IOC(type="ip", value="203.0.113.11", first_seen=now, last_seen=now - timedelta(days=1), score=50,
                severity="medium", status="active", source_count=1, categories=["scanner"], tags=[]),
            IOC(type="domain", value="evil.example", first_seen=now, last_seen=now, score=75, severity="high",
                status="active", source_count=1, categories=["phishing"], tags=[]),
            IOC(type="url", value="http://bad.example/x", first_seen=now, last_seen=now, score=30, severity="low",
                status="expired", source_count=1, categories=[], tags=[]),
        ]
        db.add_all(rows)
        db.flush()
        db.add(Sighting(ioc_id=rows[0].id, connector_id=con.id, first_seen=now, last_seen=now, confidence=80,
                        categories=["c2"]))
        db.commit()
        return [r.id for r in rows]


def test_iocs_list_filter_patch_export(client):
    ids = _seed_iocs()
    r = client.get("/api/iocs").json()
    assert r["total"] == 3 and r["items"][0]["value"] == "203.0.113.10"
    assert client.get("/api/iocs", params={"type": "domain"}).json()["total"] == 1
    assert client.get("/api/iocs", params={"q": "113.1"}).json()["total"] == 2
    assert client.get("/api/iocs", params={"severity": "critical"}).json()["total"] == 1
    assert client.get("/api/iocs", params={"status": "all"}).json()["total"] == 4
    assert client.get("/api/iocs", params={"min_score": 70}).json()["total"] == 2
    assert client.get("/api/iocs", params={"category": "phishing"}).json()["total"] == 1
    assert client.get("/api/iocs", params={"min_sources": 2}).json()["total"] == 1
    assert client.get("/api/iocs", params={"min_sources": 0}).status_code == 422
    assert client.get("/api/iocs", params={"new_hours": 24}).json()["total"] == 3
    assert client.get("/api/iocs", params={"new_hours": 24, "status": "all"}).json()["total"] == 4
    cid = next(i["id"] for i in client.get("/api/connectors").json()["items"] if i["kind"] == "fake_feed")
    assert client.get("/api/iocs", params={"source": cid}).json()["total"] == 1
    assert client.get("/api/iocs", params={"sort": "bad"}).status_code == 422
    d = client.get(f"/api/iocs/{ids[0]}").json()
    assert d["sightings"][0]["connector_name"] == "Renamed" and d["first_seen"].endswith("Z")
    p = client.patch(f"/api/iocs/{ids[1]}", json={"severity_override": "high", "note": "seen in SOC"}, headers=H)
    assert p.status_code == 200 and p.json()["severity"] == "high" and p.json()["note"] == "seen in SOC"
    assert client.get("/api/iocs", params={"severity": "high"}).json()["total"] == 2
    p = client.patch(f"/api/iocs/{ids[1]}", json={"status": "false_positive"}, headers=H)
    assert p.json()["status"] == "false_positive"
    assert client.patch(f"/api/iocs/{ids[1]}", json={"status": "allowlisted"}, headers=H).status_code == 422
    a = client.post(f"/api/iocs/{ids[2]}/allowlist", json={"reason": "ours"}, headers=H)
    assert a.json()["status"] == "allowlisted"
    assert client.get("/api/allowlist").json()["total"] == 1
    csv_ = client.get("/api/iocs/export", params={"format": "csv", "status": "all"})
    assert csv_.status_code == 200 and csv_.text.count("\n") == 5
    stix = client.get("/api/iocs/export", params={"format": "stix"}).json()
    assert stix["type"] == "bundle"
    ind = [o for o in stix["objects"] if o["type"] == "indicator"]
    assert ind[0]["pattern"] == "[ipv4-addr:value = '203.0.113.10']"
    assert client.get("/api/iocs/export", params={"format": "json"}).json()["items"][0]["value"] == "203.0.113.10"
    dash = client.get("/api/dashboard").json()
    assert dash["totals"]["active"] == 1 and len(dash["series"]) == 14 and dash["series"][-1]["new"] == 4
    assert dash["series"][-1]["removed"] == dash["removed_24h"] == 3
    src = next(x for x in dash["sources"] if x["id"] == cid)
    assert src["ioc_count"] == 1 and src["category"] == "feed"


def test_allowlist_sweeps_cidr(client):
    r = client.post("/api/allowlist", json={"type": "cidr", "value": "203.0.113.0/24", "reason": "lab"}, headers=H)
    assert r.status_code == 201, r.text
    assert r.json()["iocs_allowlisted"] == 1
    assert client.get("/api/iocs").json()["total"] == 0
    assert client.post("/api/allowlist", json={"type": "ip", "value": "not-an-ip"}, headers=H).status_code == 422


def test_edl_token_auth(client):
    with SessionLocal() as db:
        now = datetime.now(timezone.utc)
        db.add(IOC(type="ip", value="198.51.100.7", first_seen=now, last_seen=now, score=95, severity="critical",
                   status="active", source_count=3, categories=["botnet"], tags=[]))
        db.commit()
    t = client.post("/api/edl-tokens", json={"name": "palo"}, headers=H).json()
    token = t["token"]
    assert "token" not in client.get("/api/edl-tokens").json()["items"][0]
    anon = TestClient(client.app)
    assert anon.get("/edl/wrong-token/ip.txt").status_code == 401
    r = anon.get(f"/edl/{token}/ip.txt")
    assert r.status_code == 200 and r.text.strip() == "198.51.100.7" and r.headers["content-type"].startswith("text/plain")
    assert "203.0.113.10" in anon.get(f"/edl/{token}/removed/ip.txt").text
    assert anon.get(f"/edl/{token}/bogus.txt").status_code == 404
    assert client.get("/api/edl-tokens").json()["items"][0]["last_used_at"] is not None


def test_settings_validation(client):
    s = client.get("/api/settings").json()
    assert s["severity_thresholds"]["critical"] == 85
    bad = client.put("/api/settings", json={"severity_thresholds": {"critical": 50, "high": 70}}, headers=H)
    assert bad.status_code == 422 and "decreasing" in bad.json()["detail"]
    assert client.put("/api/settings", json={"nope": 1}, headers=H).status_code == 422
    assert client.put("/api/settings", json={"retention_days": "x"}, headers=H).status_code == 422
    ok = client.put("/api/settings", json={"retention_days": 30, "severity_thresholds": {"critical": 90}}, headers=H)
    assert ok.status_code == 200 and ok.json()["retention_days"] == 30
    assert ok.json()["severity_thresholds"] == {"critical": 90, "high": 70, "medium": 45, "low": 20}


def test_darkweb_and_notify(client):
    assert client.post("/api/darkweb/assets", json={"kind": "email", "value": "bad"}, headers=H).status_code == 422
    for kw in ("iit", "data", "Leaked"):  # too short / too generic: would never match or flood FPs
        assert client.post("/api/darkweb/assets", json={"kind": "keyword", "value": kw}, headers=H).status_code == 422
    a = client.post("/api/darkweb/assets", json={"kind": "domain", "value": "Example.COM"}, headers=H)
    assert a.status_code == 201 and a.json()["value"] == "example.com"
    assert client.post("/api/darkweb/assets", json={"kind": "domain", "value": "example.com"}, headers=H).status_code == 409
    assert client.post("/api/darkweb/scan", headers=H).json()["status"] == "queued"
    s = client.get("/api/darkweb/summary").json()
    assert s["assets"] == 1 and s["last_scan"]["status"] == "queued"
    assert client.get("/api/darkweb/findings").json() == {"items": [], "total": 0}
    ch = client.post("/api/notify/channels", json={"kind": "webhook", "name": "hook", "secret": "tok",
                                                   "config": {"url": "https://example.invalid"}}, headers=H)
    assert ch.status_code == 201 and ch.json()["has_secret"] and "tok" not in ch.text
    assert client.get("/api/notify/catalog").status_code == 200


def test_errors_are_readable(client):
    r = client.get("/api/iocs/not-a-number")
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)
    assert client.get("/api/does-not-exist").json() == {"detail": "Not found"}


def test_enrich_delegates(client, monkeypatch):
    import app.enrich as enrich_mod
    calls = []
    monkeypatch.setattr(enrich_mod, "enrich", lambda db, t, v, r: calls.append((t, v, r)) or {"providers": {}})
    r = client.get("/api/enrich/domain/Evil-Site.COM", params={"refresh": "true"})
    assert r.status_code == 200 and calls == [("domain", "evil-site.com", True)]
    assert client.get("/api/enrich/ip/999.1.1.1").status_code == 422


def test_spa_fallback(tmp_path, monkeypatch):
    import app.main as main
    (tmp_path / "index.html").write_text("<html>jassi</html>")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")
    monkeypatch.setattr(main, "STATIC_DIR", tmp_path)
    c = TestClient(main.create_app())
    assert c.get("/iocs/42").text == "<html>jassi</html>"
    assert "immutable" in c.get("/assets/app.js").headers["cache-control"]
    assert c.get("/../../etc/passwd").text == "<html>jassi</html>"
    assert c.get("/api/nope").status_code == 404
