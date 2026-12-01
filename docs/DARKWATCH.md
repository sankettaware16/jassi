# Jassi DarkWatch — dark-web & leak monitoring

DarkWatch is the child product of Jassi. It continuously watches the organisation's
assets on ransomware leak sites, infostealer-log intelligence, onion search, Certificate
Transparency and public code, turns hits into de-duplicated **findings**, and notifies the right
people. It shares auth, DB, worker, connectors framework and notification channels with Jassi.

## 1. Workflow

```
dw_assets (enabled) ──► run_scan(db)  [worker, every settings.darkweb_scan_hours = 6 h,
                         │             or POST /api/darkweb/scan]
                         ├─ seed_darkweb_connectors() on first run (keyless sources enabled)
                         ├─ for each enabled connector with category 'darkweb':
                         │     connector.search(assets) ─► Finding(asset_value, source, title,
                         │                                  url, severity, fingerprint, data)
                         │     upsert_finding()  (dedupe by fingerprint, keep triage status)
                         │     update connector last_run/last_status/last_error/last_count
                         └─ notify NEW / REOPENED findings ─► app.notify.dispatch()
                                                              ─► Slack / Teams / webhook / email
```

Code: `backend/app/darkweb/scan.py`, `backend/app/darkweb/matching.py`,
`backend/app/connectors/dw_*.py`, `backend/app/notify/`.

## 2. Asset model

| kind | example | used by |
|---|---|---|
| `domain` | `acme.com` | all sources; its brand label (`acme`) is derived with the offline PSL |
| `email` | `ceo@acme.com` | Hudson Rock (per-email infection), Ahmia, ransomware (email domain) |
| `brand` | `Acme Corp` | ransomware.live (victim names), Ahmia |
| `keyword` | `project-falcon` | ransomware.live, Ahmia |
| `ip` | `203.0.113.10` | Ahmia (mentions); reserved for future sources |

Guidance for operators: register every primary domain (all TLD variants you own — they are
treated as *owned* and never reported as look-alikes), VIP / admin mailboxes, the brand name and
distinctive project/product names. Avoid generic words.

## 3. Matching rules (false-positive guards)

- Terms shorter than **4 characters** are never matched or searched (`hp`, `abc`).
- Generic words (`matching.COMMON_WORDS`: `data`, `leak`, `hacked`, `breach`, `group`, `systems`,
  …) are never matched on their own — a live scan with keyword `data` produced 215 bogus
  ransomware.live "victims" (`... Data Leak`). The API rejects such keyword/brand assets (and any
  shorter than 4 chars) with 422; multi-word phrases (`IIT Bombay`, `Data Systems Corp`) are fine.
  A domain whose label is generic (`data.com`) still matches exactly but gets no label/look-alike
  matching.
- Matching is case-insensitive and **whole word**: the term must not be adjacent to a letter or
  digit (`acme` matches `Acme Ltd` and `acme-login.com`, not `acmeplex`).
- Domain → exact host or any sub-domain (`eu.acme.com` matches `acme.com`); the domain's root
  label is used for name matching only when it is ≥ 4 characters.
- Ahmia results are re-checked locally (Ahmia itself matches fuzzily).
- Look-alike detection excludes the asset domain, its sub-domains and every other registered
  domain asset.

## 4. Sources & severity

| Source (kind) | Access | What | Severity |
|---|---|---|---|
| ransomware.live (`ransomware_live`) | keyless | `/v2/recentvictims` (last 100 posts) + `/v2/searchvictims/{term}` history (≤10 terms/scan) | **critical** victim domain/website = asset domain (or sub-domain); **high** victim name contains brand/keyword/domain label; high for email-domain match |
| Hudson Rock Cavalier (`hudsonrock_cavalier`) | keyless | infostealer-infected machines per domain / email | domain: **critical** employees > 0, **high** users > 0, **medium** third parties only; email: **critical** if corporate credentials on the machine, else high |
| Ahmia (`ahmia_search`) | keyless | onion search engine (clearnet); search token read from homepage form | **high** when the exact domain/email appears, else **medium** |
| crt.sh (`crtsh_lookalike`) | keyless | valid (non-expired) certificates for names containing the brand label | **high** typosquat (label edit distance ≤ 1 for labels ≤ 5 chars, ≤ 2 otherwise; includes TLD swaps), **medium** brand-containing (`acme-secure-login.com`, `acme.github.io`) |
| GitHub (`github_leaks`) | token (free PAT, no scopes) | code search `"domain" password OR secret OR api_key` | **high**; repos of orgs in `ignore_orgs` are skipped |

ransomware.live answers `404 {"error": "No victims found ..."}` for a search term with no history;
that is treated as "no hits", not an error.

Politeness/limits: 1 request per asset; Ahmia max 10 assets per scan, rotated hourly when more
exist, 2 s delay; GitHub 7 s delay (10 searches/min); crt.sh 60 s timeout, 1 retry, a timeout
skips that asset without failing the scan; Hudson Rock aborts the source after 3 consecutive
lookup errors. Hudson Rock data never stores masked passwords/logins.

**Paste sites:** there is currently no reliable free, keyless paste search (psbdmp has been
intermittently down and returns HTML challenges; Pastebin scraping API requires a paid PRO
account + IP allow-listing). Not shipped; see roadmap.

## 5. De-duplication

`fingerprint = sha256(source | stable key parts)` (lower-cased), unique in `dw_findings`:

| source | key |
|---|---|
| ransomware_live | group, victim name, asset |
| hudsonrock (domain) | domain + order-of-magnitude buckets of employees/users/third parties |
| hudsonrock (email) | email + set of compromise dates |
| ahmia | asset + onion URL |
| crtsh | asset + look-alike registered domain (or full host on shared platforms) |
| github | asset + repo + path |

Re-scans therefore update `last_seen` instead of creating duplicates. Count buckets (0, 1–9,
10–99, …) and new infection dates create a *new* fingerprint ⇒ a fresh alert only when the
exposure materially changes. Each source can also set `data._material`; when it changes on a
`resolved` finding, the finding is **reopened**.

## 6. Triage lifecycle

```
new ──► acknowledged ──► resolved ──(material change)──► new (re-alerted)
  └──────────────► false_positive   (never reopened, never re-alerted)
```
- `new`: notified once (`notified_at` set when at least one channel accepted it).
- `acknowledged`: analyst owns it; re-sightings only bump `last_seen`.
- `resolved`: closed; reopened only if `_material` (or title/url/severity when absent) changes.
- `false_positive`: suppressed permanently for that fingerprint.
Status changes go through `PATCH /api/darkweb/findings/{id}` and are audited.

## 7. Notification routing

`dispatch(db, event, severity, title, body, data)` sends to every **enabled** channel whose
`events` contains the event (or `*`) and whose `min_severity ≤ severity`. Events:
`darkweb.finding`, `ti.critical`, `connector.error`, `output.error`. Messages link to
`APP_BASE_URL` + `data.path` (e.g. `/darkweb?finding=42`).

- Storm control: per source run at most 10 individual alerts (highest severity first); the rest
  are rolled into one digest message.
- Rate limit: ≤ 30 messages per channel per hour (in-memory, per worker process); suppressed
  count is appended to the next delivered message as a digest note.
- `dispatch` never raises; failures are logged without secrets (webhook URLs are secrets and
  are stripped from error text).

| channel | secret | config |
|---|---|---|
| Slack | incoming webhook URL | — (Block Kit message) |
| Teams | Workflows/incoming webhook URL | `format`: `adaptive` (Workflows) / `messagecard` (legacy) |
| Webhook | optional bearer token | `url`, `verify_tls`; JSON `{event,severity,title,body,data,at,link,source}`, header `X-Jassi-Event`; for findings `data` = `{finding_id, source, url, asset_id, asset, severity, path}` |
| Email | SMTP password | `host, port (465 = implicit TLS), starttls, username, from, to` (comma list), 20 s timeout |

## 8. Operations

- Schedule: worker runs `run_scan` every `darkweb_scan_hours` (default 6). Hudson Rock /
  crt.sh / Ahmia sources declare 12 h defaults; scanning them every 6 h is still within polite use.
- Failure isolation: one failing source sets its connector `last_status='error'` with the
  message, keeps findings yielded before the failure, and the scan continues.
- Partial failures (one asset's crt.sh / Ahmia / Hudson Rock / GitHub / ransomware.live search
  timing out or 5xx) are skipped, collected in `Connector.warnings`, and reported in the run's
  `stats.sources.<kind>` as `status: "partial"` + `warnings` (≤10); the connector row stays
  `last_status='ok'` with `last_error = "N lookup(s) failed: ..."`.
- Every scan is a `runs` row (`job='darkweb'`, `ref_name` "DarkWatch scan") visible in
  `GET /api/runs?job=darkweb` and as `last_scan` in `GET /api/darkweb/summary`.
- Volume caps: 2,000 findings per source per scan; per-asset caps in each source.
- Retention: findings are kept (they are evidence); purge of `false_positive`/`resolved` older
  than `retention_days` is a lifecycle job concern.

## 9. Live verification (2026-11-28)

Direct `run_darkweb_job()` against a scratch DB with assets `iitb.ac.in` (domain), `IIT Bombay`
(brand), `ferrometalco.com` (a domain then on ransomware.live `/v2/recentvictims`, group
SoulGroup), plus FP probes `data` and `iit` (keywords), and a `webhook` channel → local
`127.0.0.1` listener (events `darkweb.finding`, min `low`):

- ransomware.live: `ferrometalco.com` → **critical** (domain match), alert delivered with asset,
  source, severity, ransomware.live link and `/darkweb?finding=<id>` deep link.
- Hudson Rock: `iitb.ac.in` → **critical** (693 employees, 32,901 users); `ferrometalco.com` →
  **medium** (third parties only).
- `iit` (3 chars) produced nothing; `data` produced 234 FPs before the common-word guard, 0 after.
- Storm control: 216 new findings from one source → 10 individual alerts + 1 digest.
- Re-scan ×2: 237 rows / 237 fingerprints, 0 new, 0 re-notifications (listener count unchanged).
- crt.sh was returning 404/502 during the test: reported as `partial` with per-asset warnings,
  scan continued; look-alike output could not be verified live (covered by mocked tests).
- `/api/runs?job=darkweb` and `/api/darkweb/summary` keys match `frontend/src/types.ts`
  (`DwSummary`).

## 10. Roadmap (paid / keyed sources)

| Source | Value | Integration |
|---|---|---|
| HIBP domain search (paid API key, domain verification) | breached accounts per verified domain | new `dw_hibp` connector: `GET /api/v3/breacheddomain/{domain}`; finding per breach, severity by data classes (passwords → high) |
| Flare / Cyberint / SOCRadar / Recorded Future | dark-web forums, markets, Telegram, stealer logs at scale | API key connectors yielding `Finding`s; map vendor severity |
| Telegram channels | leak/ransom channels | Telethon user session (needs phone login) monitoring a curated channel list; keyword matching via `matching.py` |
| Intelligence X (free tier limited) | pastes, leaks, darknet | `intelx` connector with phonebook + search, key optional |
| Hudson Rock commercial API | full stealer logs, credentials | replaces Cavalier free endpoint |
| DNS twist generation | typosquats without certificates | generate permutations, resolve A/MX, flag registered ones |

Each new source is a single `connectors/dw_<name>.py` file implementing `search()`; scan,
dedupe, triage and notifications need no change.
