"""One-click Kibana setup (app/outputs/kibana.py) and POST /api/outputs/{id}/kibana."""
import json
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_kibana")

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.api.auth import reset_rate_limit  # noqa: E402
from app.db import Base, engine, init_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.outputs.kibana import RULES, install_kibana_assets, rule_body  # noqa: E402

KB = "http://kibana.test:5601"
CFG = {"url": "http://es.test:9200", "auth": "basic", "username": "elastic", "index": "jassi-threat-intel",
       "kibana_url": KB + "/"}
H = {"X-Requested-With": "jassi"}


def _status(version="8.19.12"):
    respx.get(f"{KB}/api/status").respond(json={"version": {"number": version}})


def test_missing_kibana_url():
    res = install_kibana_assets({**CFG, "kibana_url": ""}, "pw")
    assert res["ok"] is False and res["steps"][0]["step"] == "Kibana URL"


def test_rule_body_shape():
    b = rule_body(*RULES[2], "jassi-threat-intel")
    assert b["type"] == "threat_match" and b["query"] == "dns.question.name:*"
    assert b["threat_index"] == ["jassi-threat-intel*"]
    assert b["threat_mapping"] == [{"entries": [{"field": "dns.question.name", "type": "mapping",
                                                 "value": "threat.indicator.url.domain"}]}]
    assert b["risk_score"] == 73 and b["severity"] == "high" and b["interval"] == "5m"
    assert b["from"] == "now-6m" and b["enabled"] is True and b["threat_indicator_path"] == "threat.indicator"
    assert "logs-*" in b["index"]


@respx.mock
def test_full_install_creates_everything():
    _status()
    respx.get(f"{KB}/api/data_views/data_view/jassi-threat-intel").respond(404, json={"message": "not found"})
    dv = respx.post(f"{KB}/api/data_views/data_view").respond(json={"data_view": {"id": "jassi-threat-intel"}})
    rules = respx.post(f"{KB}/api/detection_engine/rules").respond(json={"id": "x"})
    res = install_kibana_assets(CFG, "pw")
    assert res["ok"] is True and res["kibana_version"] == "8.19.12"
    assert [s["step"] for s in res["steps"]] == ["Kibana status", "Data view"] + [f"Rule {r[0]}" for r in RULES]
    req = dv.calls[0].request
    assert req.headers["kbn-xsrf"] == "jassi" and req.headers["authorization"].startswith("Basic ")
    body = json.loads(req.content)["data_view"]
    assert body["title"] == "jassi-threat-intel*" and body["timeFieldName"] == "@timestamp"
    assert body["id"] == "jassi-threat-intel" and body["name"] == "Jassi threat intel"
    assert rules.call_count == 4
    ids = {json.loads(c.request.content)["rule_id"] for c in rules.calls}
    assert ids == {"jassi-ip-match-source", "jassi-ip-match-destination", "jassi-domain-match-dns", "jassi-url-match"}


@respx.mock
def test_idempotent_rerun_updates_existing():
    _status()
    respx.get(f"{KB}/api/data_views/data_view/jassi-threat-intel").respond(json={"data_view": {}})
    respx.post(f"{KB}/api/detection_engine/rules").respond(409, json={"message": "rule_id already exists"})
    put = respx.put(f"{KB}/api/detection_engine/rules").respond(json={"id": "x"})
    res = install_kibana_assets({**CFG, "auth": "api_key"}, "id:key")
    assert res["ok"] is True and put.call_count == 4
    assert "already present" in res["steps"][1]["message"]
    assert all("Already present" in s["message"] for s in res["steps"][2:])
    assert put.calls[0].request.headers["authorization"].startswith("ApiKey ")


@respx.mock
def test_kibana_7_falls_back_to_index_pattern():
    _status("7.17.0")
    respx.get(f"{KB}/api/saved_objects/index-pattern/jassi-threat-intel").respond(404)
    ip = respx.post(f"{KB}/api/saved_objects/index-pattern/jassi-threat-intel").respond(json={"id": "jassi-threat-intel"})
    respx.post(f"{KB}/api/detection_engine/rules").respond(json={"id": "x"})
    res = install_kibana_assets({**CFG, "auth": "none"}, None)
    assert res["ok"] is True and ip.call_count == 1
    assert json.loads(ip.calls[0].request.content)["attributes"]["title"] == "jassi-threat-intel*"
    assert "authorization" not in ip.calls[0].request.headers


@respx.mock
def test_detection_index_created_then_retry_and_partial_failure():
    _status()
    respx.get(f"{KB}/api/data_views/data_view/jassi-threat-intel").respond(json={})
    rules = respx.post(f"{KB}/api/detection_engine/rules").mock(side_effect=[
        httpx.Response(400, json={"message": "index .siem-signals-default does not exist / not found"}),
        httpx.Response(200, json={"id": "1"}),
        httpx.Response(200, json={"id": "2"}),
        httpx.Response(500, json={"message": "boom"}),
        httpx.Response(200, json={"id": "4"}),
    ])
    idx = respx.post(f"{KB}/api/detection_engine/index").respond(json={"acknowledged": True})
    res = install_kibana_assets(CFG, "pw")
    assert idx.call_count == 1 and rules.call_count == 5
    oks = [s["ok"] for s in res["steps"]]
    assert oks == [True, True, True, True, False, True] and res["ok"] is False
    assert "boom" in res["steps"][4]["message"]


@respx.mock
def test_security_app_missing_and_unauthorised():
    _status()
    respx.get(f"{KB}/api/data_views/data_view/jassi-threat-intel").respond(json={})
    respx.post(f"{KB}/api/detection_engine/rules").respond(404, json={"message": "Not Found"})
    res = install_kibana_assets(CFG, "pw")
    assert res["steps"][1]["ok"] is True
    assert all(not s["ok"] and "detection engine" in s["message"] for s in res["steps"][2:])

    respx.get(f"{KB}/api/status").respond(401, json={"message": "Unauthorized"})
    res = install_kibana_assets(CFG, "bad")
    assert len(res["steps"]) == 1 and "401" in res["steps"][0]["message"]


@respx.mock
def test_unreachable_kibana():
    respx.get(f"{KB}/api/status").mock(side_effect=httpx.ConnectError("refused"))
    res = install_kibana_assets(CFG, None)
    assert res["ok"] is False and "Cannot reach Kibana" in res["steps"][0]["message"]


@pytest.fixture(scope="module")
def client():
    assert engine.url.database.startswith("jassi_"), "tests must run on a jassi_* test database"
    init_db()
    with engine.begin() as conn:
        names = ", ".join(t.name for t in Base.metadata.sorted_tables)
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    reset_rate_limit()
    with TestClient(create_app()) as c:
        assert c.post("/api/setup", json={"username": "admin", "password": "correct-horse-1"}, headers=H).status_code == 200
        yield c


def test_api_kibana_endpoint(client):
    r = client.post("/api/outputs", json={"kind": "elasticsearch", "config": {**CFG, "kibana_url": ""},
                                          "secret": "pw-secret", "enabled": False}, headers=H)
    oid = r.json()["id"]
    assert client.post(f"/api/outputs/{oid}/kibana", headers=H).status_code == 422
    assert client.patch(f"/api/outputs/{oid}", json={"config": CFG}, headers=H).status_code == 200
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{KB}/api/status").respond(json={"version": {"number": "8.19.12"}})
        m.get(f"{KB}/api/data_views/data_view/jassi-threat-intel").respond(json={})
        rules = m.post(f"{KB}/api/detection_engine/rules").respond(json={"id": "x"})
        res = client.post(f"/api/outputs/{oid}/kibana", headers=H)
    assert res.status_code == 200 and res.json()["ok"] is True and len(res.json()["steps"]) == 6
    assert rules.calls[0].request.headers["authorization"].startswith("Basic ")
    assert "pw-secret" not in res.text
    audit = client.get("/api/audit").json()
    assert any(i.get("action") == "output.kibana_setup" for i in audit["items"]) and "pw-secret" not in str(audit)
