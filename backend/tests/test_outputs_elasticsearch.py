import json
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
import respx

from app.connectors.base import ConnectorError
from app.outputs.base import doc_id, ioc_doc
from app.outputs.elasticsearch import BULK_CHUNK, ElasticsearchOutput, es_doc

ES = "https://es.local:9200"
NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


def _ioc(i: int, type_: str = "ip", value: str | None = None):
    return SimpleNamespace(id=i, type=type_, value=value or f"203.0.113.{i % 250}", first_seen=NOW,
                           last_seen=NOW, updated_at=NOW, score=80, severity="high", severity_override=None,
                           effective_severity="high", status="active", source_count=2, categories=["c2"],
                           tags=[], expires_at=None)


def _out(**cfg):
    config = {"url": ES, "auth": "basic", "username": "elastic", **cfg}
    return ElasticsearchOutput(config, "pw", httpx.Client())


@respx.mock
def test_test_reports_cluster_version_and_licence_8x():
    respx.get(f"{ES}/").respond(json={"cluster_name": "prod", "version": {"number": "8.15.1"}})
    respx.get(f"{ES}/_license").respond(json={"license": {"type": "basic", "status": "active"}})
    ok, msg = _out().test()
    assert ok and "prod" in msg and "8.15.1" in msg and "basic" in msg


@respx.mock
def test_test_opensearch_and_licence_failure_ignored():
    respx.get(f"{ES}/").respond(json={"cluster_name": "os", "version": {"number": "2.11.0", "distribution": "opensearch"}})
    ok, msg = _out().test()
    assert ok and "OpenSearch 2.11.0" in msg


@respx.mock
def test_test_auth_failure_message():
    respx.get(f"{ES}/").respond(401, json={"error": "unauthorized"})
    ok, msg = _out().test()
    assert not ok and "401" in msg


@respx.mock
def test_api_key_header_encodes_raw_pair():
    route = respx.get(f"{ES}/").respond(json={"cluster_name": "c", "version": {"number": "9.0.0"}})
    respx.get(f"{ES}/_license").respond(404)
    out = ElasticsearchOutput({"url": ES, "auth": "api_key"}, "myid:mykey", httpx.Client())
    assert out.test()[0]
    assert route.calls[0].request.headers["authorization"] == "ApiKey bXlpZDpteWtleQ=="


@respx.mock
def test_setup_8x_uses_composable_template_and_creates_index():
    respx.get(f"{ES}/").respond(json={"cluster_name": "c", "version": {"number": "8.12.0"}})
    tpl = respx.put(f"{ES}/_index_template/jassi-threat-intel").respond(json={"acknowledged": True})
    respx.head(f"{ES}/jassi-threat-intel").respond(404)
    create = respx.put(f"{ES}/jassi-threat-intel").respond(json={"acknowledged": True})
    _out().setup()
    body = json.loads(tpl.calls[0].request.content)
    props = body["template"]["mappings"]["properties"]
    assert props["threat"]["properties"]["indicator"]["properties"]["ip"] == {"type": "ip"}
    assert props["jassi"]["properties"]["cidr"] == {"type": "ip_range"}
    assert create.called


@respx.mock
def test_setup_legacy_template_below_7_8_and_existing_index():
    respx.get(f"{ES}/").respond(json={"cluster_name": "c", "version": {"number": "7.6.2"}})
    legacy = respx.put(f"{ES}/_template/jassi-threat-intel").respond(json={"acknowledged": True})
    respx.head(f"{ES}/jassi-threat-intel").respond(200)
    _out().setup()
    body = json.loads(legacy.calls[0].request.content)
    assert "mappings" in body and "template" not in body


def test_es_doc_moves_cidr_out_of_indicator_ip():
    d = es_doc(ioc_doc(_ioc(1, "cidr", "198.51.100.0/24"), ["feed"]))
    assert "ip" not in d["threat"]["indicator"] and d["jassi"]["cidr"] == "198.51.100.0/24"
    ip = es_doc(ioc_doc(_ioc(2), ["feed"]))
    assert ip["threat"]["indicator"]["ip"] == "203.0.113.2"


@respx.mock
def test_push_bulk_partial_errors_and_delete_404():
    def handler(request):
        lines = request.content.decode().strip().split("\n")
        assert request.headers["content-type"] == "application/x-ndjson"
        items = []
        i = 0
        while i < len(lines):
            action = json.loads(lines[i])
            op, meta = next(iter(action.items()))
            if op == "index":
                i += 2
                if len(items) == 1:
                    items.append({"index": {"_id": meta["_id"], "status": 400,
                                            "error": {"type": "mapper_parsing_exception", "reason": "bad"}}})
                else:
                    items.append({"index": {"_id": meta["_id"], "status": 201, "result": "created"}})
            else:
                i += 1
                items.append({"delete": {"_id": meta["_id"], "status": 404, "result": "not_found"}})
        return httpx.Response(200, json={"took": 3, "errors": True, "items": items})

    respx.post(f"{ES}/_bulk").mock(side_effect=handler)
    ups = [ioc_doc(_ioc(i), ["a"]) for i in range(3)]
    dels = [ioc_doc(_ioc(9, "domain", "evil.example"), [])]
    stats = _out().push(ups, dels)
    assert stats["indexed"] == 2 and stats["deleted"] == 1 and stats["errors"] == 1
    assert "mapper_parsing_exception" in stats["error_samples"][0]


@respx.mock
def test_push_chunks_and_uses_deterministic_ids():
    calls = []

    def handler(request):
        lines = request.content.decode().strip().split("\n")
        metas = [json.loads(lines[i])["index"] for i in range(0, len(lines), 2)]
        calls.append(metas)
        return httpx.Response(200, json={"errors": False, "items": [{"index": {"_id": m["_id"], "status": 200}} for m in metas]})

    respx.post(f"{ES}/_bulk").mock(side_effect=handler)
    ups = [ioc_doc(_ioc(i, "ip", f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}"), []) for i in range(BULK_CHUNK + 5)]
    stats = _out().push(ups, [])
    assert stats["indexed"] == BULK_CHUNK + 5 and len(calls) == 2
    assert calls[0][0]["_id"] == doc_id("ip", "10.0.0.0")


@respx.mock
def test_push_http_error_raises():
    respx.post(f"{ES}/_bulk").respond(403, json={"error": {"root_cause": [{"type": "security_exception", "reason": "no"}]}})
    with pytest.raises(ConnectorError, match="403"):
        _out().push([ioc_doc(_ioc(1), [])], [])


@respx.mock
def test_verify_off_uses_own_client():
    route = respx.get(f"{ES}/").respond(json={"cluster_name": "c", "version": {"number": "8.0.0"}})
    respx.get(f"{ES}/_license").respond(404)
    out = _out(verify_tls=False)
    assert out._client() is not out.http
    assert out.test()[0] and route.called
