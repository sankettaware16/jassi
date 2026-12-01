import json

import httpx
import pytest
import respx

import app.connectors  # noqa: F401  (fills the registry)
from app.connectors.base import REGISTRY, ConnectorError, make_http

URLHAUS_CSV = '''################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"3363620","2025-01-01 10:00:05","http://1.2.3.4:5555/i","online","2025-01-01 11:00:00","malware_download","32-bit,elf,mips,Mozi","https://urlhaus.abuse.ch/url/3363620/","geenensp"
"3363619","2025-01-01 09:00:05","https://bad.example.com/a.exe","offline","","malware_download","exe,AgentTesla","https://urlhaus.abuse.ch/url/3363619/","abuse_ch"
'''


def run(kind, config=None, secret=None):
    with make_http() as http:
        return list(REGISTRY[kind](config or {}, secret, http).fetch())


@respx.mock
def test_urlhaus():
    route = respx.get("https://urlhaus-api.abuse.ch/v2/files/exports/k/recent.csv").mock(
        return_value=httpx.Response(200, text=URLHAUS_CSV))
    out = run("urlhaus", secret="k")
    assert [i.value for i in out] == ["http://1.2.3.4:5555/i", "https://bad.example.com/a.exe"]
    assert out[0].confidence == 90 and out[1].confidence == 60
    assert out[0].categories[0] == "malware" and "botnet" in out[0].categories
    assert "mozi" in out[0].tags and out[0].ref == "https://urlhaus.abuse.ch/url/3363620/"
    assert out[0].last_seen.hour == 11 and out[1].last_seen.hour == 9
    assert len(run("urlhaus", {"online_only": True}, secret="k")) == 1
    assert route.calls.last.request.headers["Auth-Key"] == "k"


def test_urlhaus_requires_key():
    with make_http() as http:
        c = REGISTRY["urlhaus"]({}, None, http)
        ok, msg = c.test()
        assert not ok and "Auth-Key" in msg
        with pytest.raises(ConnectorError):
            c.fetch()


@respx.mock
def test_feodo():
    data = [
        {"ip_address": "50.16.16.211", "port": 443, "status": "online", "hostname": None, "as_number": 14618,
         "as_name": "AMAZON", "country": "US", "first_seen": "2023-05-01 10:00:00",
         "last_online": "2025-01-02", "malware": "QakBot"},
        {"ip_address": "8.8.4.5", "port": 8080, "status": "offline", "first_seen": "2023-05-01 10:00:00",
         "last_online": None, "malware": "Emotet"},
        {"bogus": True},
    ]
    respx.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json").mock(
        return_value=httpx.Response(200, json=data))
    out = run("feodo_tracker")
    assert [i.value for i in out] == ["50.16.16.211", "8.8.4.5"]
    assert out[0].categories == ["c2", "botnet"] and "qakbot" in out[0].tags
    assert out[0].confidence == 100 and out[1].confidence == 75
    assert out[1].last_seen == out[1].first_seen


@respx.mock
def test_sslbl():
    body = "# abuse.ch SSLBL\n# Firstseen,DstIP,DstPort\n2025-01-01 10:00:00,185.1.2.3,443\n2025-01-01 11:00:00,185.1.2.4,8443\n"
    respx.get("https://sslbl.abuse.ch/blacklist/sslipblacklist.csv").mock(return_value=httpx.Response(200, text=body))
    out = run("sslbl_ip")
    assert [i.value for i in out] == ["185.1.2.3", "185.1.2.4"]
    assert out[0].categories == ["c2"] and out[0].raw == {"port": "443"}


TF = {"query_status": "ok", "data": [
    {"id": "1", "ioc": "45.1.2.3:443", "threat_type": "botnet_cc", "ioc_type": "ip:port",
     "malware": "win.cobalt_strike", "malware_printable": "Cobalt Strike", "confidence_level": 100,
     "first_seen": "2025-01-01 10:00:00 UTC", "last_seen": None, "tags": ["CobaltStrike", "c2"]},
    {"id": "2", "ioc": "evil-payload.example.com", "threat_type": "payload_delivery", "ioc_type": "domain",
     "malware_printable": "LockBit", "confidence_level": 75, "first_seen": "2025-01-01 10:00:00 UTC", "tags": None},
    {"id": "3", "ioc": "http://x.example/p.bin", "threat_type": "payload_delivery", "ioc_type": "url",
     "malware_printable": "", "confidence_level": 50, "first_seen": "2025-01-01 10:00:00 UTC", "tags": []},
    {"id": "4", "ioc": "d41d8cd98f00b204e9800998ecf8427e", "threat_type": "payload", "ioc_type": "md5_hash"},
]}


@respx.mock
def test_threatfox():
    route = respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(return_value=httpx.Response(200, json=TF))
    out = run("threatfox", {"days": 3}, secret="tfkey")
    assert [(i.type, i.value) for i in out] == [
        ("ip", "45.1.2.3"), ("domain", "evil-payload.example.com"), ("url", "http://x.example/p.bin")]
    assert out[0].categories == ["c2"] and out[0].confidence == 100 and "cobalt-strike" in out[0].tags
    assert out[1].categories[0] == "malware" and "ransomware" in out[1].categories
    assert out[0].ref == "https://threatfox.abuse.ch/ioc/1/"
    req = route.calls.last.request
    assert json.loads(req.content) == {"query": "get_iocs", "days": 3} and req.headers["Auth-Key"] == "tfkey"


@respx.mock
def test_threatfox_auth_failure_reported():
    respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "unknown_auth_key"}))
    with make_http() as http:
        ok, msg = REGISTRY["threatfox"]({}, None, http).test()
    assert not ok and "Auth-Key" in msg
