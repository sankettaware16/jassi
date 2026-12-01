import json

import httpx
import respx

import app.connectors  # noqa: F401  (fills the registry)
from app.connectors.base import REGISTRY, make_http

URL = "https://feeds.example.com/list"


def run(config, secret=None):
    with make_http() as http:
        return list(REGISTRY["generic_feed"]({"url": URL, **config}, secret, http).fetch())


@respx.mock
def test_text_auto_detect():
    body = "# header\n1.2.3.4\n10.0.0.0/8 some comment\nevil.example.com\nhxxp://bad[.]example/x\n5.6.7.8:443\n???\n"
    respx.get(URL).mock(return_value=httpx.Response(200, text=body))
    out = run({"category": "c2", "confidence": 85})
    assert [(i.type, i.value) for i in out] == [
        ("ip", "1.2.3.4"), ("cidr", "10.0.0.0/8"), ("domain", "evil.example.com"),
        ("url", "http://bad.example/x"), ("ip", "5.6.7.8")]
    assert all(i.categories == ["c2"] and i.confidence == 85 for i in out)


@respx.mock
def test_csv_column_and_auth_header():
    body = "ip,first_seen,score\n1.1.1.9,2025-01-01,90\n2.2.2.9,2025-01-01,80\n"
    route = respx.get(URL).mock(return_value=httpx.Response(200, text=body))
    out = run({"format": "csv", "column": "0", "ioc_type": "ip", "auth_header": "X-Api-Key"}, secret="s3")
    assert [i.value for i in out if i.value != "ip"] == ["1.1.1.9", "2.2.2.9"]
    assert route.calls.last.request.headers["X-Api-Key"] == "s3"
    assert run({"format": "csv", "column": "0"})[0].value == "1.1.1.9"


@respx.mock
def test_jsonl_nested_key():
    body = "\n".join(json.dumps(x) for x in [
        {"ioc": {"value": "bad.example.org"}}, {"ioc": {"value": "https://x.example/a"}}, {"other": 1}]) + "\nnot json\n"
    respx.get(URL).mock(return_value=httpx.Response(200, text=body))
    out = run({"format": "jsonl", "column": "ioc.value"})
    assert [(i.type, i.value) for i in out] == [("domain", "bad.example.org"), ("url", "https://x.example/a")]


@respx.mock
def test_regex_extraction():
    body = "blocked host=1.2.3.4 reason=ssh\nblocked host=5.6.7.8 reason=web\n"
    respx.get(URL).mock(return_value=httpx.Response(200, text=body))
    out = run({"regex": r"host=(\S+)", "ioc_type": "ip", "category": "bruteforce"})
    assert [i.value for i in out] == ["1.2.3.4", "5.6.7.8"] and out[0].categories == ["bruteforce"]


@respx.mock
def test_test_validates_config():
    with make_http() as http:
        assert not REGISTRY["generic_feed"]({}, None, http).test()[0]
        assert not REGISTRY["generic_feed"]({"url": URL, "regex": "("}, None, http).test()[0]
        respx.get(URL).mock(return_value=httpx.Response(200, text="1.2.3.4\n"))
        assert REGISTRY["generic_feed"]({"url": URL}, None, http).test()[0]
