import json
import socket
import threading
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import respx

from app.outputs.base import ioc_doc
from app.outputs.syslog import SyslogOutput, cef_line
from app.outputs.webhook import WebhookOutput

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


def _doc(value="203.0.113.5", type_="ip", sev="critical"):
    ioc = SimpleNamespace(id=7, type=type_, value=value, first_seen=NOW, last_seen=NOW, updated_at=NOW,
                          score=91, severity=sev, severity_override=None, effective_severity=sev,
                          status="active", source_count=3, categories=["c2"], tags=[], expires_at=None)
    return ioc_doc(ioc, ["URLhaus", "Feodo"])


@respx.mock
def test_webhook_json_batches_with_bearer_and_headers():
    route = respx.post("https://hook.local/x").respond(200)
    out = WebhookOutput({"url": "https://hook.local/x", "batch_size": 2, "headers": '{"X-Env": "prod"}'},
                        "tok", httpx.Client())
    stats = out.push([_doc(), _doc("203.0.113.6")], [_doc("203.0.113.7")])
    assert stats["requests"] == 2 and stats["indexed"] == 2 and stats["deleted"] == 1
    req = route.calls[0].request
    assert req.headers["authorization"] == "Bearer tok" and req.headers["x-env"] == "prod"
    body = json.loads(req.content)
    assert body["event"] == "jassi.indicators" and len(body["upserts"]) == 2 and body["deletes"] == []
    assert len(json.loads(route.calls[1].request.content)["deletes"]) == 1


@respx.mock
def test_webhook_ndjson_and_test_failure():
    route = respx.post("https://hook.local/n").respond(200)
    out = WebhookOutput({"url": "https://hook.local/n", "format": "ndjson"}, None, httpx.Client())
    out.push([_doc()], [_doc("203.0.113.9")])
    lines = route.calls[0].request.content.decode().strip().split("\n")
    assert [json.loads(x)["event"] for x in lines] == ["jassi.indicator.upsert", "jassi.indicator.delete"]
    respx.post("https://hook.local/bad").respond(401)
    ok, msg = WebhookOutput({"url": "https://hook.local/bad"}, None, httpx.Client()).test()
    assert not ok and "401" in msg
    ok, msg = WebhookOutput({"url": "https://hook.local/n", "headers": "[1]"}, None, httpx.Client()).test()
    assert not ok and "JSON object" in msg


def test_cef_line_format_and_escaping():
    line = cef_line(_doc("http://evil.example/a=b|c", "url"), "upsert")
    assert line.startswith("CEF:0|Jassi|ThreatIntel|1.0|ioc_upsert|Threat indicator|10|")
    assert "request=http://evil.example/a\\=b|c" in line and "cn1=91" in line and "cs3=URLhaus,Feodo" in line
    rm = cef_line(_doc(), "delete")
    assert "|ioc_remove|" in rm and "src=203.0.113.5" in rm


def test_syslog_tcp_delivery():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    got: list[bytes] = []

    def serve():
        conn, _ = srv.accept()
        with conn:
            while chunk := conn.recv(65536):
                got.append(chunk)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    out = SyslogOutput({"host": "127.0.0.1", "port": port, "protocol": "tcp"}, None, httpx.Client())
    stats = out.push([_doc()], [_doc("203.0.113.8")])
    t.join(5)
    srv.close()
    lines = b"".join(got).decode().strip().split("\n")
    assert stats == {"indexed": 1, "deleted": 1, "errors": 0}
    assert len(lines) == 2 and lines[0].startswith("<130>1 ") and "CEF:0|Jassi" in lines[0]


def test_syslog_udp_json_and_unreachable_tcp():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(5)
    out = SyslogOutput({"host": "127.0.0.1", "port": rx.getsockname()[1], "format": "json"}, None, httpx.Client())
    out.push([_doc()], [])
    data = rx.recv(65536).decode()
    rx.close()
    assert json.loads(data.split(" - - - ", 1)[1])["action"] == "upsert"
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead = s.getsockname()[1]
    s.close()
    ok, msg = SyslogOutput({"host": "127.0.0.1", "port": dead, "protocol": "tcp"}, None, httpx.Client()).test()
    assert not ok and "Cannot connect" in msg
