# Jassi — Threat Intel Pipeline · Architecture & contracts

Jassi collects malicious IPs, CIDRs, domains and URLs from many free threat-intel sources,
normalises and de-duplicates them, scores each indicator by how many independent sources
report it (weighted by source reliability, confidence, recency, category), decides severity,
manages the indicator lifecycle (expiry, unblocking, retention), and delivers the result to
a SIEM (Elasticsearch/ELK first, any version 7.x/8.x/9.x, free or licensed), firewalls
(External Dynamic Lists) and webhooks. **Jassi DarkWatch** is the child product: it watches
your organisation's assets (domains, emails, brands, keywords) on dark-web / leak sources and
notifies you.

This file is the contract between modules. Update it when changing an interface.

## Stack
- Backend: Python 3.12, FastAPI, SQLAlchemy 2.x (sync engine, psycopg 3), PostgreSQL 16,
  httpx, APScheduler, pydantic v2, argon2-cffi, cryptography (Fernet), itsdangerous.
- Frontend: React 19 + TypeScript + Vite + Tailwind v4 + @tanstack/react-query +
  react-router-dom 7. Design:
  white page / black in dark mode, soft grey tiles without borders, pill buttons, big tight
  headlines, one blue accent, severity colours always with text.
- Deploy: `docker compose` — services `db` (postgres:16-alpine), `app` (API + built UI on
  :8080), `worker` (scheduler, same image, `python -m app.worker`). Optional profile `elk`:
  elasticsearch + kibana 8.x single node for trials. `./install.sh` = one-click install.

## Layout
```
backend/
  pyproject.toml
  app/
    main.py            FastAPI app, mounts routers under /api, serves UI from app/static
    worker.py          scheduler process (single active worker via pg advisory lock)
    config.py          env settings (DATABASE_URL, APP_SECRET, APP_BASE_URL)
    db.py              engine, SessionLocal, Base, get_db dependency, init_db()
    models.py          ALL ORM models (owner: core) — see "Data model"
    security.py        password hashing, session cookie, require_user/require_admin deps,
                       encrypt_secret()/decrypt_secret() (Fernet from APP_SECRET)
    settings_store.py  get_setting(db,key)/set_setting(db,key,value) with DEFAULTS dict
    audit.py           audit(db, actor, action, target, detail)
    iocs/normalize.py  normalize(type, value) -> (type, value) | None  (validation, refang,
                       lowercase domains, strip URL fragments, IPv4/IPv6, CIDR)
    iocs/allowlist.py  built-in safety allowlist + DB allowlist matching
    iocs/scoring.py    score_ioc(...) -> (score, severity, breakdown)
    iocs/ingest.py     ingest(db, connector, indicators) bulk upsert + rescore touched
    iocs/lifecycle.py  run_maintenance(db): rescore/decay, expire, purge, allowlist sweep
    connectors/base.py Connector base class, Indicator dataclass, registry
    connectors/*.py    one file per source (feeds, enrichment, darkweb)
    outputs/base.py    Output base class + registry
    outputs/elasticsearch.py, outputs/webhook.py, outputs/syslog.py
    darkweb/           DarkWatch: sources, matching, notifications
    notify/            channels: slack, teams, generic webhook, email (SMTP)
    api/*.py           routers (auth, setup, dashboard, iocs, connectors, outputs,
                       allowlist, settings, runs, audit, edl, enrich, darkweb)
  tests/
frontend/              Vite app; `npm run build` → frontend/dist (copied to app/static in image)
deploy/Dockerfile      multi-stage (node build → python runtime)
docker-compose.yml, install.sh, .env.example
```

## Data model (backend/app/models.py is the source of truth)
- `users` id, username (unique), password_hash, role ('admin'|'analyst'), created_at, last_login_at
- `settings` key (pk), value (JSONB)
- `connectors` id, kind (registry key), name, enabled, config (JSONB, non-secret), secret_enc
  (Fernet text or NULL), schedule_minutes, reliability ('A'..'E'), last_run_at, last_success_at,
  last_status ('never'|'ok'|'error'|'running'), last_error, last_count, created_at,
  state (JSONB, incremental cursor saved only after a successful ingest, e.g. OTX modified_since)
- `iocs` id (bigint), type ('ip'|'cidr'|'domain'|'url'), value, unique(type,value);
  first_seen, last_seen, score (0-100 int), severity ('critical'|'high'|'medium'|'low'|'info'),
  status ('active'|'expired'|'allowlisted'|'false_positive'|'revoked'), source_count,
  categories text[], tags text[], score_breakdown JSONB, severity_override (nullable),
  note, expires_at, status_changed_at, updated_at (bumped on ANY change that affects delivery —
  outputs sync by `updated_at > last_sync_at`), created_at.
  Indexes: (status, severity), (updated_at), (last_seen), GIN on categories.
- `sightings` id, ioc_id → iocs (cascade), connector_id → connectors (cascade),
  first_seen, last_seen, confidence (0-100), categories text[], ref (text, e.g. pulse URL),
  raw (JSONB, small), unique(ioc_id, connector_id)
- `allowlist` id, type ('ip'|'cidr'|'domain'|'url'), value, reason, created_by, created_at,
  expires_at (nullable). Domain entries match the domain and all sub-domains; CIDR matches ips.
- `outputs` id, kind ('elasticsearch'|'webhook'|'syslog'), name, enabled, config JSONB,
  secret_enc, min_severity, schedule_minutes, last_sync_at, last_status, last_error,
  last_count, created_at
- `edl_tokens` id, name, token_hash, created_at, last_used_at  (firewall pull lists)
- `runs` id, job ('connector'|'output'|'maintenance'|'darkweb'), ref_id, started_at,
  finished_at, status ('running'|'ok'|'error'), stats JSONB, error
- `audit_log` id, at, actor, action, target, detail JSONB (append-only)
- `enrichment_cache` provider, type, value (pk triple), data JSONB, fetched_at
- DarkWatch: `dw_assets` id, kind ('domain'|'email'|'keyword'|'brand'|'ip'), value, enabled,
  created_at; `dw_findings` id, asset_id → dw_assets (set null), source, title, url, severity,
  fingerprint (unique), data JSONB, status ('new'|'acknowledged'|'resolved'|'false_positive'),
  first_seen, last_seen, notified_at; `notify_channels` id, kind ('slack'|'teams'|'webhook'|
  'email'), name, enabled, config JSONB, secret_enc, min_severity, events text[]
  (e.g. ['darkweb.finding','ti.critical','connector.error']), created_at.

## Connector contract (backend/app/connectors/base.py)
```python
@dataclass
class Indicator:
    type: str            # ip|cidr|domain|url (normalised by ingest, connectors may pass raw)
    value: str
    confidence: int = 70 # 0-100, source's own confidence if it has one
    categories: list[str] = field(default_factory=list)  # from CATEGORIES
    tags: list[str] = field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    ref: str | None = None
    raw: dict | None = None    # keep < 2 KB

@dataclass
class Finding:            # DarkWatch connectors yield these instead
    asset_value: str; source: str; title: str; url: str | None; severity: str
    fingerprint: str; data: dict

class Connector:
    kind: str; name: str; category: str        # 'feed' | 'enrichment' | 'darkweb'
    description: str; homepage: str
    requires_key: bool = False; key_optional: bool = False
    ioc_types: list[str]; default_schedule_minutes: int; default_reliability: str  # 'A'..'E'
    fields: list[dict] = []   # extra config fields for UI: {name,label,type:'text'|'number'|
                              #   'select'|'bool',default,options?,help?}
    def __init__(self, config: dict, secret: str | None, http: httpx.Client): ...
    def test(self) -> tuple[bool, str]             # cheap reachability/auth check
    def fetch(self) -> Iterable[Indicator]          # feeds: full or incremental pull
    def enrich(self, type: str, value: str) -> dict # enrichment connectors
    def search(self, assets: list[dict]) -> Iterable[Finding]   # darkweb connectors
REGISTRY: dict[str, type[Connector]]   # filled by @register decorator; connectors/__init__.py
                                       # imports every module
```
CATEGORIES: `c2, botnet, ransomware, malware, phishing, exploit, bruteforce, scanner, spam,
anonymizer, proxy, suspicious, compromised`.

Built-in connectors: feeds — abuseipdb_blacklist (key), otx_pulses (key), openphish,
urlhaus, feodo_tracker, sslbl_ip, threatfox (key optional), spamhaus_drop, et_compromised,
cins_army, blocklist_de, tor_exits, dshield_block, phishing_army, botvrij, misp (url+key),
generic_feed (url + type + format text/csv/json-lines + optional regex/column).
Enrichment — virustotal, shodan (key; internetdb fallback free), censys (platform token),
abuseipdb_check, otx_lookup. DarkWatch — ransomware_live, hudsonrock_cavalier, ahmia_search,
crtsh_lookalike, github_leaks (token optional), psbdmp/paste (best-effort).

## Scoring (backend/app/iocs/scoring.py)
Per sighting i: `w_i = RELIABILITY[connector.reliability]` (A .90, B .75, C .60, D .45, E .30),
`c_i = confidence/100`, `r_i = 0.5 ** (age_days(last_seen_i) / HALF_LIFE[type])`
(ip 7d, cidr 30d, url 14d, domain 30d). Evidence `p_i = w_i * c_i * r_i`.
`base = 100 * (1 - Π(1 - p_i))` (noisy-OR: every independent source raises the score).
`corroboration = min(12, 4 * (distinct_sources - 1))`.
`category = max(CATEGORY_BONUS[c])` (c2/botnet/ransomware +15, malware/exploit +10,
phishing +8, compromised/bruteforce +5, scanner 0, suspicious 0, proxy −5, anonymizer −10,
spam −5). `score = clamp(round(base + corroboration + category), 0, 100)`.
Severity thresholds from settings (`critical ≥ 85, high ≥ 70, medium ≥ 45, low ≥ 20`, else
info). `severity_override` wins over computed severity. Breakdown stored as JSON:
`{"sources":[{"connector":..,"weight":..,"confidence":..,"recency":..,"evidence":..}],
"base":..,"corroboration":..,"category":..,"score":..,"severity":..}`.

## Lifecycle (backend/app/iocs/lifecycle.py)
Maintenance job every 30 min: (1) rescore active iocs (recency decay); (2) expire: active →
expired when `now - last_seen > TTL[type]` (ip 14d, cidr 60d, url 30d, domain 45d,
configurable) or score < `expire_below_score` (10); (3) allowlist sweep → status
'allowlisted'; (4) purge expired/allowlisted/false_positive/revoked older than
`retention_days` (90) and runs/audit beyond retention; (5) any status/score/severity change
bumps `updated_at` so outputs remove or update the indicator. Re-sighting an expired IOC
reactivates it. Delivery is capped per output by `max_indicators` (highest score first).

## Outputs (backend/app/outputs/*)
```python
class Output:
    kind: str; name: str; description: str; fields: list[dict]
    def __init__(self, config: dict, secret: str | None, http: httpx.Client): ...
    def test(self) -> tuple[bool, str]
    def setup(self) -> None                  # e.g. create ES index template
    def push(self, upserts: list[dict], deletes: list[dict]) -> dict   # stats
```
Sync job: rows changed since `last_sync_at` → those that qualify (status active, effective
severity ≥ min_severity) are upserts, the rest deletes. `ioc_doc(ioc)` (outputs/base.py)
builds the ECS document: `@timestamp, event.kind: enrichment, event.category: threat,
event.type: indicator, event.dataset: jassi.indicator, threat.indicator.type
(ipv4-addr|ipv6-addr|domain-name|url), threat.indicator.ip / .url.full / .url.domain,
threat.indicator.first_seen/last_seen/modified_at, threat.indicator.confidence
(High|Medium|Low|None), threat.indicator.provider (sources joined), threat.indicator.marking.tlp,
threat.feed.name: "Jassi", jassi.score, jassi.severity, jassi.sources[], jassi.categories[],
jassi.status, labels`. Elasticsearch doc `_id = sha1(type:value)`; bulk upsert with REST
(works on 7.x/8.x/9.x, basic or API key auth, optional CA/verify off). Index default
`jassi-threat-intel` with an index template; Kibana indicator-match rules can point at it.

Firewall EDL (pull): `GET /edl/{token}/{ip|cidr|domain|url}.txt?min_severity=high&limit=N`
plain text one per line; `GET /edl/{token}/removed/{type}.txt?since_hours=24` = indicators
that left the block list (expired/allowlisted/false positive) → unblock automation.

## API (all JSON under /api, session cookie auth, CSRF via `X-Requested-With: jassi` header)
- `GET /api/health` (no auth) · `GET /api/setup/status` → {needs_setup}
- `POST /api/setup` {username,password} first admin (only when no users)
- `POST /api/auth/login|logout` · `GET /api/auth/me`
- `GET /api/dashboard` → totals by severity/type/status, new last 24h, expired last 24h,
  per-source counts & health, top categories, 14-day ingest series, outputs health
- `GET /api/iocs?q=&type=&severity=&status=&source=&category=&page=&page_size=&sort=`
  → {items,total} · `GET /api/iocs/{id}` (with sightings, breakdown) ·
  `PATCH /api/iocs/{id}` {severity_override?, status? ('false_positive'|'revoked'|'active'),
  note?} · `POST /api/iocs/{id}/allowlist` · `GET /api/iocs/export?format=csv|json|stix&...`
- `GET /api/connectors/catalog` (registry metadata) · `GET/POST /api/connectors` ·
  `PATCH/DELETE /api/connectors/{id}` · `POST /api/connectors/{id}/test` ·
  `POST /api/connectors/{id}/run` (queued; worker picks it up) ·
  `POST /api/connectors/test-new` {kind,config,secret} (test before save)
- `GET /api/outputs/catalog`, `GET/POST /api/outputs`, `PATCH/DELETE /api/outputs/{id}`,
  `POST /api/outputs/{id}/test`, `POST /api/outputs/{id}/sync`, `POST /api/outputs/{id}/resync`
  (full re-push), `POST /api/outputs/test-new`
- `GET/POST/DELETE /api/allowlist` · `GET/PUT /api/settings` · `GET /api/runs` ·
  `GET /api/audit` · `GET/POST/DELETE /api/edl-tokens` (token shown once)
- `GET /api/enrich/{type}/{value}?refresh=` → per-provider results (cached 24h)
- DarkWatch: `GET/POST/DELETE /api/darkweb/assets`, `GET /api/darkweb/findings`,
  `PATCH /api/darkweb/findings/{id}`, `GET /api/darkweb/summary`,
  `POST /api/darkweb/scan` · `GET/POST/PATCH/DELETE /api/notify/channels`,
  `POST /api/notify/channels/{id}/test`
- Secrets are write-only over the API: responses show `has_secret: true`, never the value.

## Worker / jobs
`app/worker.py`: APScheduler BackgroundScheduler, tick every 30 s: for each enabled connector
whose `last_run_at + schedule_minutes` is due (or a queued manual run in `runs` with status
'queued'), run it with a per-job pg advisory lock, write a `runs` row. Maintenance every 30
min, outputs per schedule (default 5 min), DarkWatch scan every 6 h. HTTP: httpx with
timeout 60 s, 3 retries with backoff on 429/5xx, `User-Agent: Jassi-TI/1.0`. A failing
connector never stops the others.

## Additions after the first build (2026-11-28)
- `Connector.__init__(config, secret, http, state=None)`; connectors update `self.state`;
  `jobs.run_connector` persists it on success only. `Connector.deprecated` hides a retired source
  from seeding and the wizard (`meta()["deprecated"]`).
- Notification events: `darkweb.finding`, `ti.critical`, `connector.error`, `output.error`.
- `GET/POST/DELETE /api/users`, `PATCH /api/users/me/password` (admin manages analysts).
- Outputs keep internal sync state in `config` keys starting with `_` (`_full_marker`,
  `_retry_ids`); the API hides them and preserves them on PATCH.
- Elasticsearch docs carry `jassi.sync_marker`; a full resync deletes docs without the new
  marker (orphans) via `_delete_by_query`. Rejected docs are retried on the next sync.
- `POST /api/outputs/{id}/kibana` (admin): one-click Kibana setup from the ES output's
  `kibana_url` — data view `jassi-threat-intel*` + 4 Elastic Security indicator-match rules
  (source.ip, destination.ip, dns.question.name, url.full) on `logs-*`, `filebeat-*`, … .
- Updated-at discipline: every write stamps `updated_at = GREATEST(:now, now())` so a sync that
  runs between a job's start and its commit can never miss the change.
