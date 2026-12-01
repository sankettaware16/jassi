"""One-click Kibana / Elastic Security setup for an Elasticsearch output (docs/ELK.md).

install_kibana_assets() creates, idempotently and step by step:
  (a) a version probe (GET /api/status),
  (b) the data view 'Jassi threat intel' for '<index>*' (saved-objects index-pattern on 7.x),
  (c) Elastic Security indicator-match ('threat_match', free Basic licence) detection rules that
      match ECS source/destination IPs, DNS names and URLs in log indices against active
      critical/high Jassi indicators.
Every step reports {step, ok, message}; a failing step never hides the others.
"""
from __future__ import annotations

import ssl
from collections.abc import Callable

import httpx

from app.connectors.base import USER_AGENT
from app.outputs.elasticsearch import _api_key_header

DATA_VIEW_ID = "jassi-threat-intel"
DATA_VIEW_NAME = "Jassi threat intel"
SOURCE_INDICES = ["logs-*", "filebeat-*", "packetbeat-*", "winlogbeat-*"]
THREAT_QUERY = "jassi.status:active and jassi.severity:(critical or high)"
TIMEOUT = 20.0

# (rule_id, name, source ECS field, indicator field)
RULES: list[tuple[str, str, str, str]] = [
    ("jassi-ip-match-source", "Jassi: source IP matches threat intel", "source.ip", "threat.indicator.ip"),
    ("jassi-ip-match-destination", "Jassi: destination IP matches threat intel", "destination.ip", "threat.indicator.ip"),
    ("jassi-domain-match-dns", "Jassi: DNS query matches threat-intel domain", "dns.question.name", "threat.indicator.url.domain"),
    ("jassi-url-match", "Jassi: URL matches threat intel", "url.full", "threat.indicator.url.full"),
]


def _truthy(v, default: bool = True) -> bool:
    if v in (None, ""):
        return default
    if isinstance(v, str):
        return v.strip().lower() not in ("false", "0", "no", "off")
    return bool(v)


def _verify(config: dict):
    verify = _truthy(config.get("verify_tls"), True)
    ca = (config.get("ca_cert") or "").strip()
    if ca:
        ctx = ssl.create_default_context(cadata=ca)
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return verify


def _default_http(verify) -> httpx.Client:
    return httpx.Client(verify=verify, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})


def _reason(r: httpx.Response) -> str:
    try:
        data = r.json()
    except ValueError:
        return r.text[:300]
    if isinstance(data, dict):
        msg = data.get("message") or data.get("error") or data
        return str(msg)[:300]
    return str(data)[:300]


def _http_error(r: httpx.Response) -> str:
    if r.status_code == 401:
        return "HTTP 401: Kibana rejected the credentials (uses the same auth as the Elasticsearch output)"
    if r.status_code == 403:
        return f"HTTP 403: user lacks Kibana privileges ({_reason(r)})"
    return f"HTTP {r.status_code}: {_reason(r)}"


def rule_body(rule_id: str, name: str, field: str, indicator_field: str, index: str,
              source_indices: list[str] | None = None) -> dict:
    return {
        "rule_id": rule_id, "name": name, "type": "threat_match", "language": "kuery",
        "description": (f"Alerts when {field} in log events matches an active critical/high Jassi "
                        f"indicator ({indicator_field}). Managed by Jassi."),
        "index": list(source_indices or SOURCE_INDICES), "query": f"{field}:*",
        "threat_index": [f"{index}*"], "threat_query": THREAT_QUERY, "threat_language": "kuery",
        "threat_mapping": [{"entries": [{"field": field, "type": "mapping", "value": indicator_field}]}],
        "threat_indicator_path": "threat.indicator",
        "risk_score": 73, "severity": "high", "interval": "5m", "from": "now-6m",
        "enabled": True, "tags": ["Jassi", "Threat Intel"], "max_signals": 100,
    }


def _source_indices(config: dict) -> list[str]:
    v = config.get("kibana_rule_indices")
    if isinstance(v, str):
        v = [s.strip() for s in v.split(",")]
    return [s for s in (v or []) if s] or SOURCE_INDICES


def install_kibana_assets(es_output_config: dict, secret: str | None,
                          http_factory: Callable[[object], httpx.Client] | None = None) -> dict:
    """Create the Jassi data view and indicator-match rules in Kibana. Returns {ok, steps, kibana_version}."""
    config = es_output_config or {}
    steps: list[dict] = []

    def step(name: str, ok: bool, message: str) -> None:
        steps.append({"step": name, "ok": ok, "message": str(message)[:500]})

    def done(version: str | None = None) -> dict:
        return {"ok": bool(steps) and all(s["ok"] for s in steps), "steps": steps, "kibana_version": version}

    base = str(config.get("kibana_url") or "").strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        step("Kibana URL", False, "Add the Kibana URL (http:// or https://) to this Elasticsearch destination first")
        return done()
    index = str(config.get("index") or "jassi-threat-intel").strip()

    headers = {"kbn-xsrf": "jassi", "Content-Type": "application/json"}
    auth = None
    mode = config.get("auth") or "basic"
    if mode == "basic" and secret:
        auth = (config.get("username") or "elastic", secret)
    elif mode == "api_key" and secret:
        headers["Authorization"] = f"ApiKey {_api_key_header(secret)}"

    try:
        verify = _verify(config)
    except ssl.SSLError as e:
        step("Kibana URL", False, f"Invalid CA certificate: {e}")
        return done()
    client = (http_factory or _default_http)(verify)

    def req(method: str, path: str, **kw) -> httpx.Response:
        return client.request(method, base + path, headers=headers, auth=auth, **kw)

    try:
        # (a) version probe — if Kibana is unreachable or rejects us, nothing else can work.
        try:
            r = req("GET", "/api/status")
        except httpx.HTTPError as e:
            msg = str(e)
            if "CERTIFICATE_VERIFY_FAILED" in msg or "SSL" in msg:
                msg = "TLS verification failed: paste the CA certificate or turn off 'Verify TLS certificate'"
            step("Kibana status", False, f"Cannot reach Kibana at {base}: {msg}")
            return done()
        if r.status_code >= 400:
            step("Kibana status", False, _http_error(r))
            return done()
        try:
            version = str(r.json().get("version", {}).get("number") or "")
        except (ValueError, AttributeError):
            step("Kibana status", False, "Endpoint did not return JSON — is this the Kibana URL (port 5601)?")
            return done()
        try:
            major = int(version.split(".")[0])
        except ValueError:
            major = 8
        step("Kibana status", True, f"Connected to Kibana {version or '(unknown version)'}")

        # (b) data view
        title = f"{index}*"
        try:
            step("Data view", *_data_view(req, major, title))
        except httpx.HTTPError as e:
            step("Data view", False, f"{type(e).__name__}: {e}")

        # (c) detection rules
        sources = _source_indices(config)
        index_tried = False
        for rule_id, name, field, ind in RULES:
            body = rule_body(rule_id, name, field, ind, index, sources)
            try:
                ok, msg, needs_index = _rule(req, body)
                if needs_index and not index_tried:
                    index_tried = True
                    ri = req("POST", "/api/detection_engine/index")
                    if ri.status_code < 400 or ri.status_code == 409:
                        ok, msg, needs_index = _rule(req, body)
                    else:
                        msg += f" (creating the alerts index also failed: {_http_error(ri)})"
                step(f"Rule {rule_id}", ok, msg)
            except httpx.HTTPError as e:
                step(f"Rule {rule_id}", False, f"{type(e).__name__}: {e}")
        return done(version or None)
    finally:
        if http_factory is None:
            client.close()


def _data_view(req, major: int, title: str) -> tuple[bool, str]:
    if major >= 8:
        r = req("GET", f"/api/data_views/data_view/{DATA_VIEW_ID}")
        if r.status_code == 200:
            return True, f"Data view '{DATA_VIEW_NAME}' already present"
        body = {"data_view": {"id": DATA_VIEW_ID, "name": DATA_VIEW_NAME, "title": title,
                              "timeFieldName": "@timestamp"}}
        r = req("POST", "/api/data_views/data_view", json=body)
        if r.status_code < 400:
            return True, f"Created data view '{DATA_VIEW_NAME}' for {title}"
        if r.status_code in (400, 409) and ("Duplicate" in r.text or "conflict" in r.text.lower()
                                            or "already exists" in r.text):
            return True, f"Data view '{DATA_VIEW_NAME}' already present"
        if r.status_code != 404:
            return False, f"Could not create data view: {_http_error(r)}"
    # 7.x (or data_views API missing): saved-objects index-pattern
    path = f"/api/saved_objects/index-pattern/{DATA_VIEW_ID}"
    r = req("GET", path)
    if r.status_code == 200:
        return True, f"Index pattern '{title}' already present"
    r = req("POST", path, json={"attributes": {"title": title, "timeFieldName": "@timestamp"}})
    if r.status_code < 400:
        return True, f"Created index pattern '{title}'"
    if r.status_code == 409:
        return True, f"Index pattern '{title}' already present"
    return False, f"Could not create index pattern: {_http_error(r)}"


def _rule(req, body: dict) -> tuple[bool, str, bool]:
    """Create or update one rule. Returns (ok, message, needs_alerts_index)."""
    r = req("POST", "/api/detection_engine/rules", json=body)
    if r.status_code < 400:
        return True, "Created and enabled", False
    if r.status_code == 409:
        u = req("PUT", "/api/detection_engine/rules", json=body)
        if u.status_code < 400:
            return True, "Already present — updated to the current Jassi definition", False
        return True, f"Already present (update failed: {_http_error(u)})", False
    text = r.text.lower()
    needs_index = r.status_code in (400, 404) and "index" in text and ("not found" in text or "not exist" in text)
    if r.status_code == 404:
        return False, ("Elastic Security detection engine not available (is the Security app enabled "
                       f"in this Kibana?): {_http_error(r)}"), needs_index
    if "encryptionkey" in text:
        return False, ("Kibana cannot create rules until xpack.encryptedSavedObjects.encryptionKey is set "
                       "(kibana.yml or env XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY, 32+ characters) and "
                       "Kibana is restarted"), False
    return False, f"Could not create rule: {_http_error(r)}", needs_index
