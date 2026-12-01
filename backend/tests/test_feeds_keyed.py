import json
from datetime import datetime, timedelta, timezone

import httpx
import respx

import app.connectors  # noqa: F401  (fills the registry)
from app.connectors.base import REGISTRY, make_http


def conn(kind, config=None, secret="secret-key"):
    return REGISTRY[kind](config or {}, secret, make_http())


@respx.mock
def test_abuseipdb_blacklist():
    route = respx.get("https://api.abuseipdb.com/api/v2/blacklist").mock(return_value=httpx.Response(200, json={
        "meta": {"generatedAt": "2025-01-01T00:00:00+00:00"},
        "data": [
            {"ipAddress": "185.220.101.1", "countryCode": "DE", "abuseConfidenceScore": 100,
             "lastReportedAt": "2025-01-01T10:00:00+00:00"},
            {"ipAddress": "45.9.9.9", "abuseConfidenceScore": 92, "lastReportedAt": "2025-01-01T09:00:00+00:00"},
        ]}))
    out = list(conn("abuseipdb_blacklist").fetch())
    assert [i.value for i in out] == ["185.220.101.1", "45.9.9.9"]
    assert out[0].confidence == 100 and out[1].confidence == 92
    assert out[0].categories == ["suspicious"] and out[0].tags == ["abuseipdb"]
    assert out[0].last_seen == datetime(2025, 1, 1, 10, tzinfo=timezone.utc)
    req = route.calls.last.request
    assert req.headers["Key"] == "secret-key" and req.headers["Accept"] == "application/json"
    assert req.url.params["confidenceMinimum"] == "90" and req.url.params["limit"] == "10000"


@respx.mock
def test_abuseipdb_test_uses_check_not_blacklist():
    check = respx.get("https://api.abuseipdb.com/api/v2/check").mock(return_value=httpx.Response(200, json={"data": {}}))
    bl = respx.get("https://api.abuseipdb.com/api/v2/blacklist")
    assert conn("abuseipdb_blacklist").test()[0]
    assert check.called and not bl.called and check.calls.last.request.url.params["ipAddress"] == "127.0.0.1"
    assert not conn("abuseipdb_blacklist", secret=None).test()[0]


@respx.mock
def test_abuseipdb_quota_error():
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(return_value=httpx.Response(401))
    ok, msg = conn("abuseipdb_blacklist").test()
    assert not ok and "401" in msg


def _pulse(pid, name, tags, families, indicators):
    return {"id": pid, "name": name, "tags": tags, "malware_families": families, "adversary": "",
            "modified": "2025-01-02T10:00:00.000000", "TLP": "white", "indicators": indicators}


@respx.mock
def test_otx_pulses_pagination_and_mapping():
    future = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    page1 = {"results": [_pulse("p1", "Cobalt Strike C2 servers", ["c2"], [{"display_name": "Cobalt Strike"}], [
        {"indicator": "45.1.1.1", "type": "IPv4", "created": "2025-01-01T10:00:00", "is_active": 1, "expiration": future},
        {"indicator": "c2.example.com", "type": "hostname", "created": "2025-01-01T10:00:00", "is_active": 1},
        {"indicator": "d41d8cd98f00b204e9800998ecf8427e", "type": "FileHash-MD5", "created": "2025-01-01T10:00:00"},
        {"indicator": "45.1.1.2", "type": "IPv4", "created": "2025-01-01T10:00:00", "is_active": 0},
        {"indicator": "45.1.1.3", "type": "IPv4", "created": "2025-01-01T10:00:00", "expiration": "2020-01-01T00:00:00"},
    ])], "next": "https://otx.alienvault.com/api/v1/pulses/subscribed?page=2"}
    page2 = {"results": [_pulse("p2", "Phishing campaign", ["phishing"], ["Generic"], [
        {"indicator": "http://login.example.net/x", "type": "URL", "created": "2025-01-01T10:00:00"},
        {"indicator": "10.20.0.0/16", "type": "CIDR", "created": "2025-01-01T10:00:00"},
    ])], "next": None}

    def handler(request):
        return httpx.Response(200, json=page2 if request.url.params.get("page") == "2" else page1)

    route = respx.get(url__startswith="https://otx.alienvault.com/api/v1/pulses/subscribed").mock(side_effect=handler)
    out = list(conn("otx_pulses").fetch())
    assert [(i.type, i.value) for i in out] == [
        ("ip", "45.1.1.1"), ("domain", "c2.example.com"), ("url", "http://login.example.net/x"), ("cidr", "10.20.0.0/16")]
    assert out[0].categories == ["c2"] and out[2].categories == ["phishing"]
    assert out[0].ref == "https://otx.alienvault.com/pulse/p1" and "cobalt-strike" in out[0].tags
    assert out[0].confidence == 60
    first = route.calls[0].request
    assert first.headers["X-OTX-API-KEY"] == "secret-key" and first.url.params["limit"] == "50"
    assert "modified_since" in first.url.params and route.call_count == 2


@respx.mock
def test_otx_max_pages_and_test():
    page = {"results": [], "next": "https://otx.alienvault.com/api/v1/pulses/subscribed?page=9"}
    route = respx.get(url__startswith="https://otx.alienvault.com/api/v1/pulses/subscribed").mock(
        return_value=httpx.Response(200, json=page))
    assert list(conn("otx_pulses", {"max_pages": 3}).fetch()) == [] and route.call_count == 3
    respx.get("https://otx.alienvault.com/api/v1/user/me").mock(return_value=httpx.Response(200, json={"username": "bob"}))
    ok, msg = conn("otx_pulses").test()
    assert ok and "bob" in msg


MISP_ATTRS = {"response": {"Attribute": [
    {"id": "1", "event_id": "42", "type": "ip-dst", "to_ids": True, "value": "203.0.113.10",
     "timestamp": "1735725600", "comment": "Emotet C2", "Tag": [{"name": "tlp:amber"}, {"name": "misp-galaxy:botnet"}],
     "Event": {"info": "Emotet epoch 5 infrastructure"}},
    {"id": "2", "event_id": "42", "type": "ip-dst|port", "value": "203.0.113.11|8080", "timestamp": "1735725600"},
    {"id": "3", "event_id": "43", "type": "url", "value": "https://phish.example.com/login", "timestamp": "1735725600",
     "Event": {"info": "Phishing wave"}},
    {"id": "4", "event_id": "43", "type": "sha256", "value": "abc"},
]}}


@respx.mock
def test_misp_restsearch():
    route = respx.post("https://misp.example.org/attributes/restSearch").mock(return_value=httpx.Response(200, json=MISP_ATTRS))
    out = list(conn("misp", {"url": "https://misp.example.org/", "lookback_days": 3}).fetch())
    assert [(i.type, i.value) for i in out] == [
        ("ip", "203.0.113.10"), ("ip", "203.0.113.11"), ("url", "https://phish.example.com/login")]
    assert "c2" in out[0].categories and "botnet" in out[0].categories
    assert out[1].categories == ["suspicious"] and out[2].categories == ["phishing"]
    assert out[0].ref == "https://misp.example.org/events/view/42" and out[0].raw["tlp"] == "tlp:amber"
    assert out[0].last_seen == datetime(2025, 1, 1, 10, tzinfo=timezone.utc)
    req = route.calls.last.request
    body = json.loads(req.content)
    assert req.headers["Authorization"] == "secret-key"
    assert body["last"] == "3d" and body["to_ids"] is True and "ip-dst|port" in body["type"] and body["page"] == 1


@respx.mock
def test_misp_test_and_insecure_tls():
    respx.get("https://misp.local/servers/getVersion").mock(return_value=httpx.Response(200, json={"version": "2.4.200"}))
    ok, msg = conn("misp", {"url": "https://misp.local", "verify_tls": False}).test()
    assert ok and "2.4.200" in msg
    assert not conn("misp", {"url": ""}).test()[0]
    respx.post("https://misp.local/attributes/restSearch").mock(return_value=httpx.Response(200, json={"response": {}}))
    assert list(conn("misp", {"url": "https://misp.local", "to_ids_only": False}).fetch()) == []
