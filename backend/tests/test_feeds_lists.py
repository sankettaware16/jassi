import json

import httpx
import respx

import app.connectors  # noqa: F401  (fills the registry)
from app.connectors.base import REGISTRY, make_http


def run(kind, config=None, secret=None):
    with make_http() as http:
        return list(REGISTRY[kind](config or {}, secret, http).fetch())


@respx.mock
def test_openphish():
    respx.get("https://openphish.com/feed.txt").mock(return_value=httpx.Response(
        200, text="https://login-bank.example.com/x\n\nhttp://paypa1.example.net/signin#a\n"))
    out = run("openphish")
    assert [i.value for i in out] == ["https://login-bank.example.com/x", "http://paypa1.example.net/signin#a"]
    assert all(i.type == "url" and i.categories == ["phishing"] and i.confidence == 90 for i in out)


@respx.mock
def test_openphish_probe():
    respx.get("https://openphish.com/feed.txt").mock(return_value=httpx.Response(200, text="https://a.example/x\n"))
    with make_http() as http:
        assert REGISTRY["openphish"]({}, None, http).test()[0]


@respx.mock
def test_simple_ip_lists():
    respx.get("https://rules.emergingthreats.net/blockrules/compromised-ips.txt").mock(
        return_value=httpx.Response(200, text="# comment\n1.2.3.4\n5.6.7.8\n"))
    respx.get("https://cinsscore.com/list/ci-badguys.txt").mock(return_value=httpx.Response(200, text="9.9.8.8\n"))
    respx.get("https://lists.blocklist.de/lists/all.txt").mock(
        return_value=httpx.Response(200, text="1.1.2.2\n2001:db8::5\n"))
    respx.get("https://check.torproject.org/torbulkexitlist").mock(return_value=httpx.Response(200, text="4.4.4.4\n"))
    et = run("et_compromised")
    assert [i.value for i in et] == ["1.2.3.4", "5.6.7.8"] and et[0].categories == ["compromised"]
    assert run("cins_army")[0].categories == ["scanner", "bruteforce"]
    assert [i.value for i in run("blocklist_de")] == ["1.1.2.2", "2001:db8::5"]
    tor = run("tor_exits")[0]
    assert tor.categories == ["anonymizer"] and tor.confidence == 40


@respx.mock
def test_phishing_army_and_botvrij():
    respx.get("https://phishing.army/download/phishing_army_blocklist.txt").mock(
        return_value=httpx.Response(200, text="# Phishing Army\n# header\nbad-login.example.com\nfake.example.org\n"))
    respx.get("https://www.botvrij.eu/data/ioclist.domain").mock(
        return_value=httpx.Response(200, text="# botvrij\nevil.example.com # APT dropper\n"))
    respx.get("https://www.botvrij.eu/data/ioclist.ip-dst").mock(
        return_value=httpx.Response(200, text="203.0.113.9 # C2 server\n"))
    pa = run("phishing_army")
    assert [i.value for i in pa] == ["bad-login.example.com", "fake.example.org"] and pa[0].type == "domain"
    bv = run("botvrij")
    assert [(i.type, i.value) for i in bv] == [("domain", "evil.example.com"), ("ip", "203.0.113.9")]
    assert bv[0].categories == ["malware"]


@respx.mock
def test_dshield_block():
    body = (
        "#   DShield.org Recommended Block List\n#\n"
        "Start\tEnd\tNetblock\tAttacks\tName\tCountry\temail\n"
        "45.148.10.0\t45.148.10.255\t24\t8432\tTECHOFF SRV LIMITED\tNL\tabuse@example\n"
        "80.94.95.0\t80.94.95.255\t24\t5000\t\tRO\t\n"
    )
    respx.get("https://feeds.dshield.org/block.txt").mock(return_value=httpx.Response(200, text=body))
    out = run("dshield_block")
    assert [i.value for i in out] == ["45.148.10.0/24", "80.94.95.0/24"]
    assert out[0].type == "cidr" and out[0].categories == ["scanner"] and out[0].raw["attacks"] == "8432"


@respx.mock
def test_spamhaus_drop():
    v4 = "\n".join([
        json.dumps({"cidr": "1.10.16.0/20", "sblid": "SBL256894", "rir": "apnic"}),
        json.dumps({"cidr": "2.56.192.0/22", "sblid": "SBL459831", "rir": "ripencc"}),
        json.dumps({"type": "metadata", "timestamp": 1700000000, "size": 2, "records": 2}),
    ])
    v6 = json.dumps({"cidr": "2001:db8::/32", "sblid": "SBL1", "rir": "arin"}) + "\n"
    respx.get("https://www.spamhaus.org/drop/drop_v4.json").mock(return_value=httpx.Response(200, text=v4))
    v6_route = respx.get("https://www.spamhaus.org/drop/drop_v6.json").mock(return_value=httpx.Response(200, text=v6))
    out = run("spamhaus_drop")
    assert [i.value for i in out] == ["1.10.16.0/20", "2.56.192.0/22", "2001:db8::/32"]
    assert out[0].type == "cidr" and out[0].categories == ["suspicious"] and "hijacked" in out[0].tags
    assert out[0].ref.endswith("SBL256894")
    calls = v6_route.call_count
    assert len(run("spamhaus_drop", {"include_v6": False})) == 2 and v6_route.call_count == calls
