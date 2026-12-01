import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_outputs")

from datetime import datetime, timezone  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.connectors.base import ConnectorError  # noqa: E402
from app.connectors.enrich_abuseipdb_check import AbuseIPDBCheck  # noqa: E402
from app.connectors.enrich_censys import Censys  # noqa: E402
from app.connectors.enrich_common import Throttle  # noqa: E402
from app.connectors.enrich_otx_lookup import OTXLookup, section  # noqa: E402
from app.connectors.enrich_shodan import Shodan  # noqa: E402
from app.connectors.enrich_virustotal import VirusTotal, url_id  # noqa: E402
from app.db import SessionLocal, engine, init_db  # noqa: E402
from app.enrich import enrich  # noqa: E402
from app.models import IOC, ConnectorRow  # noqa: E402
from app.security import encrypt_secret  # noqa: E402

VT = "https://www.virustotal.com/api/v3"


def c(cls, secret="k", **cfg):
    return cls(cfg, secret, httpx.Client())


@respx.mock
def test_virustotal_ip_url_and_not_found():
    respx.get(f"{VT}/ip_addresses/203.0.113.1").respond(json={"data": {"attributes": {
        "last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60, "undetected": 20},
        "as_owner": "BadNet", "country": "XX", "reputation": -20}}})
    r = c(VirusTotal, requests_per_minute=100).enrich("ip", "203.0.113.1")
    assert r["verdict"] == "malicious" and r["score"] == 7 and r["details"]["as_owner"] == "BadNet"
    assert r["link"].endswith("/ip-address/203.0.113.1")
    route = respx.get(f"{VT}/urls/{url_id('http://x.example/a')}").respond(404)
    r = c(VirusTotal, requests_per_minute=100).enrich("url", "http://x.example/a")
    assert route.called and r["verdict"] == "unknown"
    assert route.calls[0].request.headers["x-apikey"] == "k"
    with pytest.raises(ConnectorError):
        c(VirusTotal, secret=None).enrich("ip", "203.0.113.1")


@respx.mock
def test_virustotal_domain_clean_and_auth_error():
    respx.get(f"{VT}/domains/example.org").respond(json={"data": {"attributes": {
        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 10},
        "categories": {"a": "business"}}}})
    assert c(VirusTotal, requests_per_minute=100).enrich("domain", "example.org")["verdict"] == "clean"
    respx.get(f"{VT}/ip_addresses/8.8.8.8").respond(401)
    ok, msg = c(VirusTotal, requests_per_minute=100).test()
    assert not ok and "401" in msg


def test_throttle_raises_when_wait_too_long():
    t = Throttle(1)
    t.acquire()
    with pytest.raises(ConnectorError, match="rate limit"):
        t.acquire(max_wait=1)


@respx.mock
def test_shodan_internetdb_and_key_host():
    respx.get("https://internetdb.shodan.io/203.0.113.2").respond(json={
        "ip": "203.0.113.2", "ports": [22, 80], "vulns": ["CVE-2023-1"], "tags": ["self-signed"],
        "hostnames": [], "cpes": []})
    r = c(Shodan, secret=None).enrich("ip", "203.0.113.2")
    assert r["verdict"] == "suspicious" and r["details"]["ports"] == [22, 80] and r["details"]["source"] == "internetdb"
    respx.get("https://internetdb.shodan.io/203.0.113.3").respond(404, json={"detail": "No information available"})
    assert c(Shodan, secret=None).enrich("ip", "203.0.113.3")["verdict"] == "unknown"
    route = respx.get("https://api.shodan.io/shodan/host/203.0.113.4").respond(json={
        "ports": [443], "tags": ["c2"], "org": "X", "vulns": {"CVE-1": {}}})
    r = c(Shodan).enrich("ip", "203.0.113.4")
    assert r["verdict"] == "malicious" and r["details"]["org"] == "X" and route.calls[0].request.url.params["key"] == "k"
    with pytest.raises(ConnectorError):
        c(Shodan).enrich("domain", "x.example")


@respx.mock
def test_censys_parse_and_403_message():
    route = respx.get("https://api.platform.censys.io/v3/global/asset/host/203.0.113.5").respond(json={
        "result": {"resource": {"ip": "203.0.113.5", "autonomous_system": {"asn": 64500, "name": "AS"},
                                "location": {"country": "NL"},
                                "services": [{"port": 443, "protocol": "HTTP", "threats": [{"name": "Cobalt Strike"}]},
                                             {"port": 22, "protocol": "SSH", "labels": [{"value": "remote-access"}]}]}}})
    r = c(Censys).enrich("ip", "203.0.113.5")
    assert r["verdict"] == "malicious" and r["details"]["threats"] == ["Cobalt Strike"] and r["details"]["ports"] == [22, 443]
    req = route.calls[0].request
    assert req.headers["authorization"] == "Bearer k" and "censys.api.v3.host" in req.headers["accept"]
    respx.get("https://api.platform.censys.io/v3/global/asset/host/8.8.8.8").respond(403)
    ok, msg = c(Censys).test()
    assert not ok and "Personal Access Token" in msg


@respx.mock
def test_abuseipdb_check_parse():
    route = respx.get("https://api.abuseipdb.com/api/v2/check").respond(json={"data": {
        "abuseConfidenceScore": 100, "totalReports": 321, "numDistinctUsers": 50, "countryCode": "RU",
        "isWhitelisted": False}})
    r = c(AbuseIPDBCheck).enrich("ip", "203.0.113.6")
    assert r["verdict"] == "malicious" and r["score"] == 100 and r["details"]["totalReports"] == 321
    assert route.calls[0].request.url.params["maxAgeInDays"] == "90"
    assert route.calls[0].request.headers["key"] == "k"


@respx.mock
def test_otx_sections_and_parse():
    assert section("domain", "example.com") == "domain"
    assert section("domain", "a.evil.example.com") == "hostname"
    assert section("ip", "2001:db8::1") == "IPv6"
    respx.get("https://otx.alienvault.com/api/v1/indicators/IPv4/203.0.113.7/general").respond(json={
        "pulse_info": {"count": 12, "pulses": [{"name": "Emotet C2", "tags": ["emotet"]}]}, "validation": []})
    r = c(OTXLookup).enrich("ip", "203.0.113.7")
    assert r["verdict"] == "malicious" and r["score"] == 12 and r["details"]["pulses"][0]["name"] == "Emotet C2"
    respx.get("https://otx.alienvault.com/api/v1/indicators/domain/google.com/general").respond(json={
        "pulse_info": {"count": 2, "pulses": []}, "validation": [{"source": "majestic", "name": "top"}]})
    assert c(OTXLookup).enrich("domain", "google.com")["verdict"] == "clean"


@pytest.fixture()
def db():
    if not str(engine.url.database).startswith("jassi_"):
        pytest.skip("needs a dedicated jassi_* test database")
    init_db()
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE iocs, sightings, connectors, enrichment_cache RESTART IDENTITY CASCADE"))
    s = SessionLocal()
    yield s
    s.close()


@respx.mock
def test_enrich_cache_errors_and_jassi(db):
    now = datetime.now(timezone.utc)
    db.add_all([
        ConnectorRow(kind="abuseipdb_check", name="AbuseIPDB", enabled=True, secret_enc=encrypt_secret("k")),
        ConnectorRow(kind="otx_lookup", name="OTX", enabled=True, secret_enc=encrypt_secret("k")),
        ConnectorRow(kind="shodan", name="Shodan", enabled=False),
        ConnectorRow(kind="urlhaus", name="URLhaus feed", enabled=True),
        IOC(type="ip", value="203.0.113.8", first_seen=now, last_seen=now, score=88, severity="critical",
            status="active", source_count=2, categories=["c2"], tags=[], score_breakdown={}),
        IOC(type="cidr", value="203.0.113.0/24", first_seen=now, last_seen=now, score=60, severity="medium",
            status="active", source_count=1, categories=[], tags=[], score_breakdown={}),
    ])
    db.commit()
    abuse = respx.get("https://api.abuseipdb.com/api/v2/check").respond(json={"data": {"abuseConfidenceScore": 10}})
    respx.get("https://otx.alienvault.com/api/v1/indicators/IPv4/203.0.113.8/general").respond(400, text="bad")

    r = enrich(db, "ip", " 203.0.113.8 ")
    assert set(r) == {"abuseipdb_check", "otx_lookup", "jassi"}
    assert r["abuseipdb_check"]["ok"] and not r["abuseipdb_check"]["cached"]
    assert r["abuseipdb_check"]["data"]["verdict"] == "clean"
    assert not r["otx_lookup"]["ok"] and "400" in r["otx_lookup"]["error"]
    assert r["jassi"]["found"] and r["jassi"]["severity"] == "critical"
    assert r["jassi"]["within_cidrs"][0]["value"] == "203.0.113.0/24"

    r2 = enrich(db, "ip", "203.0.113.8")
    assert r2["abuseipdb_check"]["cached"] and abuse.call_count == 1
    enrich(db, "ip", "203.0.113.8", refresh=True)
    assert abuse.call_count == 2
    with pytest.raises(ValueError):
        enrich(db, "ip", "not-an-ip")
