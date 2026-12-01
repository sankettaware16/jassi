"""DarkWatch sources: matching guards and each connector against mocked (live-shaped) responses."""
import httpx
import pytest
import respx

from app.connectors.base import REGISTRY
from app.connectors.dw_ahmia import parse_results, parse_token
from app.connectors.dw_crtsh import classify_lookalike
from app.connectors.dw_ransomware_live import match_victim
from app.darkweb.matching import (
    contains_term, count_bucket, fingerprint, levenshtein, root_label, search_terms,
)

DOM = {"id": 1, "kind": "domain", "value": "acmecorp.com"}
BRAND = {"id": 2, "kind": "brand", "value": "Acmecorp"}
EMAIL = {"id": 3, "kind": "email", "value": "ceo@acmecorp.com"}
SHORT = {"id": 4, "kind": "keyword", "value": "abc"}

VICTIM = {
    "activity": "Financial Services", "attackdate": "2026-11-27T15:28:00+00:00", "claim_url": "",
    "country": "GB", "data_size": None, "description": "Acme Corp is a manufacturer.",
    "discovered": "2026-11-27T16:10:45.427021+00:00", "domain": "acmecorp.com", "group": "incransom",
    "press": None, "ransom": None, "screenshot": "",
    "url": "https://www.ransomware.live/id/QWNtZUBpbmNyYW5zb20=", "victim": "Acme Corp Ltd (acmecorp.com)",
}
OTHER = {**VICTIM, "domain": "brit.com", "victim": "Brit Ltd", "url": "https://www.ransomware.live/id/x"}


def client() -> httpx.Client:
    return httpx.Client(timeout=5)


# --- matching ---------------------------------------------------------------------------------
def test_term_guards():
    assert contains_term("Acmecorp Ltd breached", "acmecorp")
    assert not contains_term("Acmecorporation", "acmecorp")
    assert contains_term("acmecorp-login.net", "acmecorp")
    assert not contains_term("abc company", "abc")  # too short -> ignored
    assert search_terms(SHORT) == []
    assert search_terms({"id": 9, "kind": "domain", "value": "hp.com"}) == ["hp.com"]
    assert root_label("www.acme.co.uk") == "acme"
    assert levenshtein("acmecorp", "acmec0rp") == 1
    assert count_bucket(0) == "0" and count_bucket(7) == "1e0" and count_bucket(569) == "1e2"
    assert fingerprint("s", "A") == fingerprint("s", "a") != fingerprint("t", "a")


def test_common_word_guards():
    # live scan with keyword 'data' produced 200+ ransomware.live 'victims' ("... Data Leak")
    data_kw = {"id": 5, "kind": "keyword", "value": "Data"}
    assert not contains_term("Xplay Data Leak", "data") and search_terms(data_kw) == []
    assert match_victim(data_kw, {**VICTIM, "domain": "", "victim": "DDC Data Leak"}) is None
    assert search_terms({"id": 6, "kind": "domain", "value": "data.com"}) == ["data.com"]
    assert classify_lookalike("data-login.net", "data.com", ["data.com"]) is None
    assert contains_term("IIT Bombay students leaked", "IIT Bombay")


def test_ransomware_matching():
    assert match_victim(DOM, VICTIM) == "critical"
    assert match_victim(BRAND, VICTIM) == "high"
    assert match_victim(DOM, OTHER) is None
    assert match_victim(SHORT, {**VICTIM, "victim": "ABC Holdings"}) is None
    name_only = {**VICTIM, "domain": "", "victim": "Acmecorp Industries"}
    assert match_victim(DOM, name_only) == "high"
    sub = {**VICTIM, "domain": "eu.acmecorp.com", "victim": "Something"}
    assert match_victim(DOM, sub) == "critical"


@respx.mock
def test_ransomware_live_search():
    respx.get("https://api.ransomware.live/v2/recentvictims").respond(json=[VICTIM, OTHER])
    respx.get("https://api.ransomware.live/v2/searchvictims/acmecorp").respond(json=[VICTIM])
    c = REGISTRY["ransomware_live"]({}, None, client())
    out = list(c.search([DOM, BRAND, SHORT]))
    assert {(f.asset_value, f.severity) for f in out} == {("acmecorp.com", "critical"), ("Acmecorp", "high")}
    assert len({f.fingerprint for f in out}) == 2
    again = list(REGISTRY["ransomware_live"]({}, None, client()).search([DOM, BRAND]))
    assert {f.fingerprint for f in again} == {f.fingerprint for f in out}
    assert out[0].url.startswith("https://www.ransomware.live/id/")


@respx.mock
def test_ransomware_live_search_404_is_no_hits():
    # live API answers 404 {"error": "No victims found for keyword ..."} for an unknown term
    respx.get("https://api.ransomware.live/v2/recentvictims").respond(json=[OTHER])
    respx.get("https://api.ransomware.live/v2/searchvictims/acmecorp").respond(
        404, json={"error": "No victims found for keyword 'acmecorp'."})
    c = REGISTRY["ransomware_live"]({}, None, client())
    assert list(c.search([DOM])) == [] and c.warnings == []


HR_DOMAIN = {
    "total": 32594, "totalStealers": 37438984, "employees": 569, "users": 31186, "third_parties": 839,
    "data": {"employees_urls": [{"occurrence": 261, "type": "Employee", "url": "https://sso.acmecorp.com/adfs/ls"}],
             "clients_urls": [], "all_urls": []},
    "last_employee_compromised": "2026-11-13T00:00:00.000Z", "stealerFamilies": {"Lumma": 10},
}
HR_EMPTY = {"total": 0, "totalStealers": 37438984, "employees": 0, "users": 0, "third_parties": 0,
            "data": {"employees_urls": [], "clients_urls": [], "all_urls": []}}
HR_EMAIL = {"message": "This email address is associated with a computer that was infected by an info-stealer",
            "stealers": [{"total_corporate_services": 3, "total_user_services": 59,
                          "date_compromised": "2026-11-25T00:00:00.000Z", "computer_name": "DESKTOP-1",
                          "operating_system": "Windows 11", "malware_path": "Not Found", "antiviruses": [],
                          "top_passwords": ["G*******3"], "top_logins": ["c**@acmecorp.com"]}]}

HR = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


@respx.mock
def test_hudsonrock_search():
    respx.get(f"{HR}/search-by-domain", params={"domain": "acmecorp.com"}).respond(json=HR_DOMAIN)
    respx.get(f"{HR}/search-by-domain", params={"domain": "quiet.org"}).respond(json=HR_EMPTY)
    respx.get(f"{HR}/search-by-email", params={"email": "ceo@acmecorp.com"}).respond(json=HR_EMAIL)
    c = REGISTRY["hudsonrock_cavalier"]({}, None, client())
    out = {f.asset_value: f for f in c.search([DOM, {"id": 5, "kind": "domain", "value": "quiet.org"}, EMAIL, BRAND])}
    assert set(out) == {"acmecorp.com", "ceo@acmecorp.com"}
    assert out["acmecorp.com"].severity == "critical" and out["acmecorp.com"].data["employees"] == 569
    assert out["ceo@acmecorp.com"].severity == "critical"
    assert "top_passwords" not in str(out["ceo@acmecorp.com"].data)


@respx.mock
def test_hudsonrock_fingerprint_buckets():
    route = respx.get(f"{HR}/search-by-domain")
    c = REGISTRY["hudsonrock_cavalier"]({}, None, client())
    route.respond(json={**HR_EMPTY, "users": 12})
    a = next(iter(c.search([DOM])))
    route.respond(json={**HR_EMPTY, "users": 15})
    b = next(iter(c.search([DOM])))
    route.respond(json={**HR_EMPTY, "users": 150, "employees": 1})
    d = next(iter(c.search([DOM])))
    assert a.severity == "high" and d.severity == "critical"
    assert a.fingerprint == b.fingerprint != d.fingerprint


AHMIA_HOME = """<form id="searchForm" class="autocomplete" action="/search/" method="get">
<input id="id_q" type="search" name="q" title="q"><input type="hidden" name="f5bf68" value="7ff489">
<input type="submit" value="Search"></form>"""
AHMIA_RESULTS = """<ol class="searchResults">
<li class="result"><h4><a
 href="/search/redirect?search_term=acmecorp.com&redirect_url=http://abcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcd.onion/leak/acme">
 Acmecorp.com database dump 2026 </a></h4><p>Full dump of acmecorp.com customers &amp; staff</p>
<cite>abcdefghijklmnopabcdefghijklmnopabcdefghijklmnopabcd.onion</cite> &mdash;
<span class="lastSeen" data-timestamp="Nov. 24, 2026, 8:56 a.m.">2 days</span></li>
<li class="result"><h4><a href="/search/redirect?search_term=acmecorp.com&redirect_url=http://zzzz.onion/">
 Unrelated market </a></h4><p>No description provided</p><cite>zzzz.onion</cite></li>
</ol>"""


def test_ahmia_parsers():
    assert parse_token(AHMIA_HOME) == {"f5bf68": "7ff489"}
    res = parse_results(AHMIA_RESULTS)
    assert len(res) == 2 and res[0]["title"] == "Acmecorp.com database dump 2026"
    assert res[0]["url"].endswith(".onion/leak/acme") and "&" in res[0]["description"]


@respx.mock
def test_ahmia_search():
    respx.get("https://ahmia.fi/").respond(text=AHMIA_HOME)
    route = respx.get("https://ahmia.fi/search/").respond(text=AHMIA_RESULTS)
    c = REGISTRY["ahmia_search"]({"delay_seconds": 0}, None, client())
    out = list(c.search([DOM, SHORT]))
    assert len(out) == 1 and out[0].severity == "high" and out[0].asset_value == "acmecorp.com"
    assert route.calls.last.request.url.params["f5bf68"] == "7ff489"
    assert route.call_count == 1  # short keyword never searched


def test_ahmia_caps_assets():
    many = [{"id": i, "kind": "keyword", "value": f"keyword{i}"} for i in range(25)]
    c = REGISTRY["ahmia_search"]({"max_assets": 50}, None, client())
    assert len(c._batch(many)) == 10


def test_crtsh_classify():
    owned = ["acmecorp.com", "acmecorp.de"]
    assert classify_lookalike("acmecorp.com", "acmecorp.com", owned) is None
    assert classify_lookalike("*.mail.acmecorp.com", "acmecorp.com", owned) is None
    assert classify_lookalike("acmecorp.de", "acmecorp.com", owned) is None
    assert classify_lookalike("acmec0rp.com", "acmecorp.com", owned) == ("acmec0rp.com", "high")
    assert classify_lookalike("acmecorp.ace.com", "acmecorp.com", owned) == ("acmecorp.ace.com", "medium")
    assert classify_lookalike("acmecorp.net", "acmecorp.com", owned) == ("acmecorp.net", "high")
    assert classify_lookalike("login.acmecorps.com", "acmecorp.com", owned) == ("acmecorps.com", "high")
    assert classify_lookalike("acmecorp-secure-login.com", "acmecorp.com", owned) == ("acmecorp-secure-login.com", "medium")
    assert classify_lookalike("acmecorp.github.io", "acmecorp.com", owned) == ("acmecorp.github.io", "medium")


@respx.mock
def test_crtsh_search():
    certs = [
        {"issuer_ca_id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": "acmecorp-login.com",
         "name_value": "acmecorp-login.com\nwww.acmecorp-login.com", "id": 111,
         "entry_timestamp": "2026-11-20T10:00:00.000", "not_before": "2026-11-20T09:00:00",
         "not_after": "2099-02-18T09:00:00", "serial_number": "aa", "result_count": 2},
        {"issuer_ca_id": 1, "issuer_name": "R11", "common_name": "acmecorp.net", "name_value": "acmecorp.net",
         "id": 112, "not_before": "2026-11-21T09:00:00", "not_after": "2099-02-19T09:00:00"},
        {"issuer_ca_id": 1, "issuer_name": "R11", "common_name": "shop.acmecorp.com",
         "name_value": "shop.acmecorp.com", "id": 113, "not_before": "2026-11-21T09:00:00",
         "not_after": "2099-02-19T09:00:00"},
        {"issuer_ca_id": 1, "issuer_name": "R11", "common_name": "acmecorp.org", "name_value": "acmecorp.org",
         "id": 114, "not_before": "2020-01-01T00:00:00", "not_after": "2020-04-01T00:00:00"},
    ]
    respx.get("https://crt.sh/").respond(json=certs)
    out = {f.data["lookalike"]: f for f in REGISTRY["crtsh_lookalike"]({}, None, client()).search([DOM])}
    assert set(out) == {"acmecorp-login.com", "acmecorp.net"}
    assert out["acmecorp.net"].severity == "high" and out["acmecorp-login.com"].severity == "medium"


@respx.mock
def test_crtsh_timeout_skips():
    respx.get("https://crt.sh/").mock(side_effect=httpx.ReadTimeout("slow"))
    c = REGISTRY["crtsh_lookalike"]({}, None, client())
    import app.connectors.base as base
    orig = base.time.sleep
    base.time.sleep = lambda s: None
    try:
        assert list(c.search([DOM])) == []
    finally:
        base.time.sleep = orig
    assert len(c.warnings) == 1 and "acmecorp" in c.warnings[0]


def test_github_without_token():
    c = REGISTRY["github_leaks"]({}, None, client())
    ok, msg = c.test()
    assert not ok and "token" in msg.lower()
    assert list(c.search([DOM])) == []


@respx.mock
def test_github_with_token():
    route = respx.get("https://api.github.com/search/code").respond(json={
        "total_count": 2, "incomplete_results": False,
        "items": [
            {"name": "config.py", "path": "app/config.py", "sha": "abc",
             "html_url": "https://github.com/someone/proj/blob/abc/app/config.py",
             "repository": {"full_name": "someone/proj"}},
            {"name": "x.env", "path": "x.env", "sha": "def", "html_url": "https://github.com/acme-org/infra/blob/def/x.env",
             "repository": {"full_name": "acme-org/infra"}},
        ]})
    c = REGISTRY["github_leaks"]({"ignore_orgs": "Acme-Org", "delay_seconds": 0}, "ghp_test", client())
    out = list(c.search([DOM, BRAND]))
    assert len(out) == 1 and out[0].severity == "high" and out[0].data["repo"] == "someone/proj"
    assert route.calls.last.request.headers["authorization"] == "Bearer ghp_test"
    assert '"acmecorp.com"' in route.calls.last.request.url.params["q"]


@pytest.mark.parametrize("kind", ["ransomware_live", "hudsonrock_cavalier", "ahmia_search",
                                  "crtsh_lookalike", "github_leaks"])
def test_registered_as_darkweb(kind):
    assert REGISTRY[kind].category == "darkweb"
    assert REGISTRY[kind].meta()["name"]
