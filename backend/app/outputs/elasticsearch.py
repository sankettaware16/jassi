"""Elasticsearch / OpenSearch output: ECS threat.indicator documents via the REST bulk API."""
from __future__ import annotations

import base64
import copy
import json
import ssl
import time

import httpx

from app.connectors.base import USER_AGENT, ConnectorError
from app.outputs.base import Output, doc_id, register_output

BULK_CHUNK = 2000

_KW = {"type": "keyword", "ignore_above": 1024}
_DATE = {"type": "date"}

MAPPINGS: dict = {
    "dynamic_templates": [{"strings_as_keyword": {"match_mapping_type": "string", "mapping": _KW}}],
    "properties": {
        "@timestamp": _DATE,
        "labels": {"properties": {"severity": _KW}},
        "tags": _KW,
        "event": {"properties": {k: _KW for k in ("kind", "category", "type", "dataset", "module")}},
        "threat": {"properties": {
            "feed": {"properties": {"name": _KW}},
            "indicator": {"properties": {
                "type": _KW, "ip": {"type": "ip"}, "confidence": _KW, "provider": _KW,
                "description": {"type": "text"},
                "first_seen": _DATE, "last_seen": _DATE, "modified_at": _DATE,
                "marking": {"properties": {"tlp": _KW}},
                "url": {"properties": {"full": _KW, "original": _KW, "domain": _KW}},
            }},
        }},
        "jassi": {"properties": {
            "id": {"type": "long"}, "ioc_type": _KW, "value": _KW, "cidr": {"type": "ip_range"},
            "score": {"type": "integer"}, "severity": _KW, "status": _KW,
            "source_count": {"type": "integer"}, "sources": _KW, "categories": _KW,
            "expires_at": _DATE, "sync_marker": _KW,
        }},
    },
}
SETTINGS = {"index": {"number_of_shards": 1, "auto_expand_replicas": "0-1"}}


def es_doc(doc: dict) -> dict:
    """ioc_doc() output adapted to the index mapping: CIDRs live in jassi.cidr (ip_range), not threat.indicator.ip."""
    if doc.get("jassi", {}).get("ioc_type") != "cidr":
        return doc
    out = copy.deepcopy(doc)
    cidr = out["threat"]["indicator"].pop("ip", None) or out["jassi"]["value"]
    out["jassi"]["cidr"] = cidr
    return out


def _bulk_id(doc: dict) -> str:
    v = doc["jassi"]
    return doc_id(v["ioc_type"], v["value"])


def _api_key_header(secret: str) -> str:
    """Accept the base64 'encoded' key Kibana shows, or a raw 'id:key' pair."""
    s = secret.strip()
    if ":" in s:
        return base64.b64encode(s.encode()).decode()
    return s


def _es_reason(r: httpx.Response) -> str:
    try:
        err = r.json().get("error")
    except ValueError:
        return r.text[:300]
    if isinstance(err, dict):
        root = (err.get("root_cause") or [err])[0]
        return f"{root.get('type', err.get('type'))}: {root.get('reason', err.get('reason'))}"[:300]
    return str(err or r.text)[:300]


@register_output
class ElasticsearchOutput(Output):
    kind = "elasticsearch"
    name = "Elasticsearch / ELK"
    description = ("Index indicators as ECS threat.indicator documents (Elasticsearch 7.x/8.x/9.x, any "
                   "licence, or OpenSearch). Works with Elastic Security indicator-match rules.")
    requires_secret = False
    secret_label = "Password or API key"
    fields = [
        {"name": "url", "label": "Elasticsearch URL", "type": "text", "default": "https://localhost:9200",
         "help": "Base URL of the cluster, e.g. https://elastic.example.com:9200"},
        {"name": "auth", "label": "Authentication", "type": "select", "default": "basic",
         "options": ["none", "basic", "api_key"],
         "help": "API key: paste the 'encoded' value Kibana shows (or id:key)."},
        {"name": "username", "label": "Username", "type": "text", "default": "elastic",
         "help": "Basic auth only"},
        {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True,
         "help": "Turn off only for self-signed test clusters; prefer pasting the CA below."},
        {"name": "ca_cert", "label": "CA certificate (PEM)", "type": "text", "multiline": True, "default": "",
         "help": "Optional. e.g. contents of config/certs/http_ca.crt"},
        {"name": "index", "label": "Index name", "type": "text", "default": "jassi-threat-intel"},
        {"name": "max_indicators", "label": "Max indicators (0 = unlimited)", "type": "number",
         "default": 0, "help": "Keep only the highest-scoring N indicators in the index."},
        {"name": "kibana_url", "label": "Kibana URL (optional, for one-click Kibana setup)", "type": "text",
         "default": "", "help": "e.g. https://kibana.example.com:5601 — uses the same credentials as above."},
    ]

    def __init__(self, config, secret, http):
        super().__init__(config, secret, http)
        self.base = str(self.cfg("url") or "").strip().rstrip("/")
        self.index = str(self.cfg("index") or "jassi-threat-intel").strip()
        self._own: httpx.Client | None = None
        self._version: tuple[int, int] | None = None
        self._distribution = "elasticsearch"
        # Set by the sync job: written to jassi.sync_marker so a full resync can drop orphans.
        self.sync_marker: str | None = None

    # --- transport -----------------------------------------------------------------------
    def _client(self) -> httpx.Client:
        verify = self.cfg("verify_tls", True)
        if isinstance(verify, str):
            verify = verify.lower() not in ("false", "0", "no", "off")
        ca = (self.cfg("ca_cert") or "").strip()
        if verify and not ca:
            return self.http
        if self._own is None:
            if ca:
                ctx = ssl.create_default_context(cadata=ca)
                if not verify:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
            else:
                ctx = False
            self._own = httpx.Client(verify=ctx, timeout=self.http.timeout,
                                     headers={"User-Agent": USER_AGENT})
        return self._own

    def _auth_kw(self) -> dict:
        mode = self.cfg("auth", "basic")
        if mode == "basic" and self.secret:
            return {"auth": (self.cfg("username") or "elastic", self.secret)}
        if mode == "api_key" and self.secret:
            return {"headers": {"Authorization": f"ApiKey {_api_key_header(self.secret)}"}}
        return {}

    def _req(self, method: str, path: str, ok: tuple[int, ...] = (), retries: int = 3, **kw) -> httpx.Response:
        """Request with retry on 429/5xx/network; statuses in `ok` are returned instead of raised."""
        if not self.base.startswith(("http://", "https://")):
            raise ConnectorError("Elasticsearch URL must start with http:// or https://")
        auth = self._auth_kw()
        headers = {**kw.pop("headers", {}), **auth.get("headers", {})}
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                r = self._client().request(method, self.base + path, headers=headers,
                                           auth=auth.get("auth"), **kw)
            except httpx.ConnectError as e:
                last = e
                if "CERTIFICATE_VERIFY_FAILED" in str(e) or "SSL" in str(e):
                    raise ConnectorError("TLS verification failed: paste the cluster CA certificate "
                                         "or turn off 'Verify TLS certificate'") from e
            except httpx.HTTPError as e:
                last = e
            else:
                if r.status_code in ok or r.status_code < 400:
                    return r
                if (r.status_code == 429 or r.status_code >= 500) and attempt < retries:
                    time.sleep(min(10.0, 2 ** attempt))
                    continue
                if r.status_code == 401:
                    raise ConnectorError("HTTP 401: authentication failed (check username/password or API key)")
                if r.status_code == 403:
                    raise ConnectorError(f"HTTP 403: user lacks privileges ({_es_reason(r)})")
                raise ConnectorError(f"HTTP {r.status_code} from Elasticsearch: {_es_reason(r)}")
            if attempt < retries:
                time.sleep(min(10.0, 2 ** attempt))
        raise ConnectorError(f"Cannot reach {httpx.URL(self.base).host}: {type(last).__name__}: {last}")

    def close(self) -> None:
        if self._own is not None:
            self._own.close()
            self._own = None

    def _info(self) -> dict:
        info = self._req("GET", "/", retries=1).json()
        ver = info.get("version", {})
        self._distribution = ver.get("distribution") or "elasticsearch"
        try:
            major, minor = (int(x) for x in str(ver.get("number", "7.10")).split(".")[:2])
        except ValueError:
            major, minor = 7, 10
        self._version = (major, minor)
        return info

    def _composable_templates(self) -> bool:
        if self._version is None:
            self._info()
        if self._distribution == "opensearch":
            return True
        return self._version >= (7, 8)

    # --- interface -----------------------------------------------------------------------
    def test(self) -> tuple[bool, str]:
        try:
            info = self._info()
            product = "OpenSearch" if self._distribution == "opensearch" else "Elasticsearch"
            msg = f"Connected to cluster '{info.get('cluster_name', '?')}' — {product} {info.get('version', {}).get('number', '?')}"
            if self._distribution != "opensearch":
                try:
                    r = self._req("GET", "/_license", retries=0, ok=(404, 405))
                    lic = r.json().get("license", {}) if r.status_code == 200 else {}
                    if lic.get("type"):
                        msg += f" ({lic['type']} licence, {lic.get('status', 'unknown')})"
                except (ConnectorError, ValueError):
                    pass
            return True, msg
        except ConnectorError as e:
            return False, str(e)
        except ValueError:
            return False, "Endpoint did not return JSON — is this an Elasticsearch URL?"
        finally:
            self.close()

    def template_body(self, composable: bool) -> dict:
        if composable:
            return {"index_patterns": [self.index], "priority": 200,
                    "template": {"settings": SETTINGS, "mappings": MAPPINGS},
                    "_meta": {"managed_by": "jassi"}}
        return {"index_patterns": [self.index], "order": 200, "settings": SETTINGS, "mappings": MAPPINGS}

    def setup(self) -> None:
        """Install the index template (composable, or legacy for ES < 7.8) and create the index."""
        if self._composable_templates():
            self._req("PUT", f"/_index_template/{self.index}", json=self.template_body(True))
        else:
            self._req("PUT", f"/_template/{self.index}", json=self.template_body(False))
        r = self._req("HEAD", f"/{self.index}", ok=(404,))
        if r.status_code == 404:
            r = self._req("PUT", f"/{self.index}", ok=(400,))
            if r.status_code == 400 and "already_exists" not in r.text:
                raise ConnectorError(f"Could not create index {self.index}: {_es_reason(r)}")

    def _marked(self, doc: dict) -> dict:
        out = es_doc(doc)
        if self.sync_marker:
            out = {**out, "jassi": {**out.get("jassi", {}), "sync_marker": self.sync_marker}}
        return out

    def push(self, upserts: list[dict], deletes: list[dict]) -> dict:
        """Bulk upsert/delete. `failed_ids` lists the jassi.id of every document ES rejected."""
        actions: list[tuple[str, str, dict | None]] = [("index", _bulk_id(d), self._marked(d)) for d in upserts]
        actions += [("delete", _bulk_id(d), None) for d in deletes]
        ioc_ids = {_bulk_id(d): d["jassi"].get("id") for d in (*upserts, *deletes)}
        stats = {"indexed": 0, "deleted": 0, "errors": 0, "error_samples": [], "failed_ids": []}
        try:
            for i in range(0, len(actions), BULK_CHUNK):
                self._bulk(actions[i:i + BULK_CHUNK], stats, ioc_ids)
        finally:
            self.close()
        return stats

    def remove_orphans(self, marker: str) -> int:
        """Delete every document not written by the full resync tagged `marker` (IOCs purged or no longer delivered)."""
        try:
            self._req("POST", f"/{self.index}/_refresh", ok=(404,))
            r = self._req("POST", f"/{self.index}/_delete_by_query",
                          params={"conflicts": "proceed", "refresh": "true"},
                          json={"query": {"bool": {"must_not": [{"term": {"jassi.sync_marker": marker}}]}}})
            data = r.json()
        finally:
            self.close()
        if data.get("failures"):
            first = data["failures"][0]
            raise ConnectorError(f"orphan cleanup partially failed: {json.dumps(first, default=str)[:300]}")
        return int(data.get("deleted", 0) or 0)

    def _bulk(self, chunk: list[tuple[str, str, dict | None]], stats: dict, ioc_ids: dict | None = None) -> None:
        lines: list[str] = []
        for op, _id, doc in chunk:
            lines.append(json.dumps({op: {"_index": self.index, "_id": _id}}))
            if doc is not None:
                lines.append(json.dumps(doc, default=str))
        body = ("\n".join(lines) + "\n").encode()
        r = self._req("POST", "/_bulk", content=body,
                      headers={"Content-Type": "application/x-ndjson"})
        data = r.json()
        for item in data.get("items", []):
            op, res = next(iter(item.items()))
            status = res.get("status", 0)
            if op == "delete":
                if status < 300 or status == 404:
                    stats["deleted"] += 1
                    continue
            elif status < 300:
                stats["indexed"] += 1
                continue
            stats["errors"] += 1
            if ioc_ids and ioc_ids.get(res.get("_id")) is not None:
                stats.setdefault("failed_ids", []).append(ioc_ids[res.get("_id")])
            if len(stats["error_samples"]) < 5:
                err = res.get("error") or {}
                reason = f"{err.get('type')}: {err.get('reason')}" if isinstance(err, dict) else str(err)
                stats["error_samples"].append(f"{op} {res.get('_id')}: {reason}"[:300])
