"""Syslog output: CEF or JSON lines over UDP, TCP or TLS (QRadar, ArcSight, Sentinel/AMA, Graylog...)."""
from __future__ import annotations

import json
import socket
import ssl
from datetime import datetime, timezone

from app.connectors.base import ConnectorError
from app.outputs.base import Output, register_output

CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}
SYSLOG_SEVERITY = {"info": 6, "low": 5, "medium": 4, "high": 3, "critical": 2}
FACILITY_LOCAL0 = 16
UDP_MAX = 8192


def _hdr(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("|", "\\|")


def _ext(v) -> str:
    return (str(v).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", "").replace("\n", "\\n"))


def cef_line(doc: dict, op: str) -> str:
    """One CEF:0 record for an ECS indicator document; op is 'upsert' or 'delete'."""
    v = doc["jassi"]
    sev = v.get("severity", "info")
    sig, name = ("ioc_upsert", "Threat indicator") if op == "upsert" else ("ioc_remove", "Threat indicator removed")
    ext: list[tuple[str, object]] = []
    t = v["ioc_type"]
    if t == "ip":
        ext.append(("src", v["value"]))
    elif t == "domain":
        ext.append(("dhost", v["value"]))
    elif t == "url":
        ext.append(("request", v["value"]))
    ext += [
        ("rt", int(datetime.fromisoformat(doc["@timestamp"]).timestamp() * 1000)),
        ("cs1Label", "iocValue"), ("cs1", v["value"]),
        ("cs2Label", "iocType"), ("cs2", t),
        ("cs3Label", "sources"), ("cs3", ",".join(v.get("sources") or [])),
        ("cs4Label", "categories"), ("cs4", ",".join(v.get("categories") or [])),
        ("cs5Label", "status"), ("cs5", v.get("status", "")),
        ("cs6Label", "severity"), ("cs6", sev),
        ("cn1Label", "score"), ("cn1", v.get("score", 0)),
        ("cn2Label", "sourceCount"), ("cn2", v.get("source_count", 0)),
        ("externalId", v.get("id", "")),
    ]
    head = "|".join(_hdr(x) for x in ("CEF:0", "Jassi", "ThreatIntel", "1.0", sig, name,
                                        str(CEF_SEVERITY.get(sev, 1))))
    return head + "|" + " ".join(f"{k}={_ext(val)}" for k, val in ext)


def json_line(doc: dict, op: str) -> str:
    return json.dumps({"action": op, **doc}, default=str, separators=(",", ":"))


@register_output
class SyslogOutput(Output):
    kind = "syslog"
    name = "Syslog (CEF / JSON)"
    description = "Stream indicator changes to any syslog receiver as CEF or JSON over UDP, TCP or TLS."
    fields = [
        {"name": "host", "label": "Host", "type": "text", "default": ""},
        {"name": "port", "label": "Port", "type": "number", "default": 514},
        {"name": "protocol", "label": "Protocol", "type": "select", "default": "udp",
         "options": ["udp", "tcp", "tls"]},
        {"name": "format", "label": "Format", "type": "select", "default": "cef", "options": ["cef", "json"]},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True},
    ]

    def _frame(self, msg: str, sev: str) -> bytes:
        pri = FACILITY_LOCAL0 * 8 + SYSLOG_SEVERITY.get(sev, 6)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        host = socket.gethostname().split(".")[0] or "jassi"
        return f"<{pri}>1 {ts} {host} jassi - - - {msg}".encode()

    def _open(self) -> socket.socket:
        host = str(self.cfg("host") or "").strip()
        if not host:
            raise ConnectorError("Syslog host is required")
        port = int(self.cfg("port", 514) or 514)
        proto = self.cfg("protocol", "udp")
        timeout = min(30.0, float(self.http.timeout.connect or 10.0))
        try:
            if proto == "udp":
                info = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
                s = socket.socket(info[0], socket.SOCK_DGRAM)
                s.settimeout(timeout)
                s.connect(info[4])
                return s
            s = socket.create_connection((host, port), timeout=timeout)
            if proto == "tls":
                ctx = ssl.create_default_context()
                verify = self.cfg("verify_tls", True)
                if verify is False or str(verify).lower() == "false":
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=host)
            return s
        except OSError as e:
            raise ConnectorError(f"Cannot connect to syslog {proto}://{host}:{port}: {e}") from e

    def _send_all(self, frames: list[bytes]) -> None:
        s = self._open()
        try:
            udp = s.type == socket.SOCK_DGRAM
            for f in frames:
                if udp:
                    s.send(f[:UDP_MAX])
                else:
                    s.sendall(f + b"\n")
        except OSError as e:
            raise ConnectorError(f"Syslog send failed: {e}") from e
        finally:
            s.close()

    def test(self) -> tuple[bool, str]:
        try:
            self._send_all([self._frame("CEF:0|Jassi|ThreatIntel|1.0|test|Jassi connectivity test|1|", "info")])
            if self.cfg("protocol", "udp") == "udp":
                return True, "Test datagram sent (UDP gives no delivery confirmation; check the receiver)"
            return True, "Connected and sent a test message"
        except ConnectorError as e:
            return False, str(e)

    def push(self, upserts: list[dict], deletes: list[dict]) -> dict:
        render = json_line if self.cfg("format", "cef") == "json" else cef_line
        frames = [self._frame(render(d, "upsert"), d["jassi"].get("severity", "info")) for d in upserts]
        frames += [self._frame(render(d, "delete"), "info") for d in deletes]
        if frames:
            self._send_all(frames)
        return {"indexed": len(upserts), "deleted": len(deletes), "errors": 0}
