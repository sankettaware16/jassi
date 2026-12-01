"""Generic HTTP webhook output: POSTs indicator changes as JSON batches or NDJSON."""
from __future__ import annotations

import json

import httpx

from app.connectors.base import ConnectorError, request_with_retry
from app.outputs.base import Output, register_output


@register_output
class WebhookOutput(Output):
    kind = "webhook"
    name = "Webhook (HTTP POST)"
    description = "POST indicator upserts and removals to any HTTP endpoint (SOAR, Logstash http input, custom DB)."
    secret_label = "Bearer token (optional)"
    fields = [
        {"name": "url", "label": "Endpoint URL", "type": "text", "default": "",
         "help": "https://soar.example.com/hooks/jassi"},
        {"name": "format", "label": "Format", "type": "select", "default": "json",
         "options": ["json", "ndjson"],
         "help": "json: one object per batch {event, upserts, deletes}; ndjson: one line per indicator."},
        {"name": "batch_size", "label": "Indicators per request", "type": "number", "default": 500},
        {"name": "headers", "label": "Extra headers (JSON object)", "type": "text", "multiline": True,
         "default": "", "help": '{"X-Api-Key": "..."}'},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True},
    ]

    def _headers(self) -> dict:
        raw = (self.cfg("headers") or "").strip()
        headers: dict = {}
        if raw:
            try:
                parsed = json.loads(raw)
            except ValueError as e:
                raise ConnectorError(f"Extra headers must be a JSON object: {e}") from e
            if not isinstance(parsed, dict):
                raise ConnectorError("Extra headers must be a JSON object")
            headers = {str(k): str(v) for k, v in parsed.items()}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        return headers

    def _send(self, content: bytes, content_type: str) -> None:
        url = str(self.cfg("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ConnectorError("Webhook URL must start with http:// or https://")
        headers = {**self._headers(), "Content-Type": content_type}
        verify = self.cfg("verify_tls", True)
        if verify is False or str(verify).lower() == "false":
            with httpx.Client(verify=False, timeout=self.http.timeout,
                              headers=dict(self.http.headers)) as c:
                request_with_retry(c, "POST", url, content=content, headers=headers)
        else:
            request_with_retry(self.http, "POST", url, content=content, headers=headers)

    def test(self) -> tuple[bool, str]:
        try:
            self._send(json.dumps({"event": "jassi.test", "upserts": [], "deletes": []}).encode(),
                       "application/json")
            return True, "Endpoint accepted a test event"
        except ConnectorError as e:
            return False, str(e)

    def push(self, upserts: list[dict], deletes: list[dict]) -> dict:
        size = max(1, int(self.cfg("batch_size", 500) or 500))
        fmt = self.cfg("format", "json")
        items = [("upsert", d) for d in upserts] + [("delete", d) for d in deletes]
        requests = 0
        for i in range(0, len(items), size):
            chunk = items[i:i + size]
            if fmt == "ndjson":
                body = "".join(json.dumps({"event": f"jassi.indicator.{op}", "indicator": d}, default=str) + "\n"
                               for op, d in chunk).encode()
                self._send(body, "application/x-ndjson")
            else:
                body = json.dumps({"event": "jassi.indicators",
                                   "upserts": [d for op, d in chunk if op == "upsert"],
                                   "deletes": [d for op, d in chunk if op == "delete"]}, default=str).encode()
                self._send(body, "application/json")
            requests += 1
        return {"indexed": len(upserts), "deleted": len(deletes), "errors": 0, "requests": requests}
