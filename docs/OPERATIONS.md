# Operating Jassi in production

## What to expect: daily volumes

With the built-in free sources enabled, Jassi typically ingests **10,000–50,000 indicator
sightings per day**, most of them IPs. After de-duplication, a few thousand to 15,000 are *new*
indicators per day. With the default 14-day IP TTL the active set settles around
**daily new × TTL** — for example 10k new IPs/day × 14 days ≈ 140k active IPs — plus domains and
URLs. PostgreSQL handles this easily (bulk upserts; the active set and 90-day history fit in a few
GB). The constraint is not Jassi, it is **what your firewall can hold** — see below.

Rules of thumb:

- Never send "everything" to a firewall. Block on **high/critical** (corroborated, fresh) and
  alert on medium in the SIEM.
- Keep **IP TTLs short** (IPs get re-assigned: cloud, residential, CGNAT) and domain/URL TTLs
  longer.
- Let the SIEM have more than the firewall: detection with context (SIEM) is cheap, blocking a
  shared IP is not.

## Tuning (UI → Settings)

| Setting | Default | When to change |
|---|---|---|
| `severity_thresholds` | critical 85, high 70, medium 45, low 20 | Raise `high` if too many indicators qualify for blocking; lower it if real threats stay medium. |
| `ttl_days` | ip 14, cidr 60, url 30, domain 45 | Shorter IP TTL = smaller block lists, faster unblocking. |
| `half_life_days` | ip 7, cidr 30, url 14, domain 30 | How fast evidence decays without re-sightings. |
| `expire_below_score` | 10 | Indicators whose decayed score drops below this expire early. |
| `reliability_weights` | A .90 … E .30 | Global weight per grade. Change a single source's **grade** on its Sources page instead. |
| `category_bonus` | C2/botnet/ransomware +15 … anonymizer −10 | Policy: e.g. set anonymizer to 0 if you want to block Tor. |
| `corroboration_per_source` / `_max` | 4 / 12 | Extra points for each additional source. |
| `retention_days` | 90 | How long inactive indicators are kept for history/search. |
| `runs_retention_days` | 30 | Job history retention. |

Per source (Sources page): enable/disable, schedule (minutes), reliability grade. Grade a source
lower if it produces false positives in your environment; higher if it proves precise.

Per destination (Outputs page / EDL URL): `min_severity` and `max_indicators` (highest score
first). Every change is applied on the next sync: indicators that no longer qualify are removed.

## Firewall block lists (EDL)

Create a token in **Settings → Firewall lists** (shown once), then point the firewall at:

```
https://jassi.example.com/edl/<token>/ip.txt?min_severity=high&limit=45000
https://jassi.example.com/edl/<token>/cidr.txt?min_severity=high
https://jassi.example.com/edl/<token>/domain.txt?min_severity=high&limit=100000
https://jassi.example.com/edl/<token>/url.txt?min_severity=critical
```

One entry per line, highest score first, so a `limit` always keeps the most dangerous entries.
Set the firewall refresh to 5–60 minutes. Use one token per firewall (revocable, `last_used_at`
shows which devices are polling).

### Typical list limits (check your model's datasheet)

| Platform | Typical limits | Suggested Jassi setting |
|---|---|---|
| Palo Alto PAN-OS EDL | IP: 50,000 total on most models, 150,000 on large models; domain/URL: ~50k–250k per list up to millions on high-end (PAN-OS 10+) | `ip.txt?min_severity=high&limit=45000` (leave headroom for other EDLs) |
| FortiGate external threat feed | ~131,072 entries per feed on small/mid models; up to ~2M on large models (FortiOS 7.x); file size cap applies | `limit=120000` (small/mid) |
| pfSense / OPNsense (URL table alias) | governed by *Firewall Maximum Table Entries* (default 400,000 / RAM) | raise the table limit or `limit=200000` |
| Check Point (Custom Intelligence Feed / IoC) | depends on gateway memory; tens to hundreds of thousands | start with `min_severity=high` |
| Cisco FMC Security Intelligence feed | ~1M+ on most FMC versions; per-device memory applies | `min_severity=high` |
| Generic / Linux ipset | `maxelem` (default 65,536) — set e.g. 262144 when creating the set | `limit` ≤ maxelem |

Always leave **10–20 % headroom** below the hard limit: when a list exceeds the limit, many
devices reject the **whole** update and keep blocking stale entries.

### Unblock workflow

Indicators leave the block list when they **expire**, are **allowlisted**, or are marked
**false positive / revoked** by an analyst. Because block lists are regenerated on every pull,
firewalls that consume EDLs unblock automatically on their next refresh. For devices managed by
scripts or SOAR (static object groups, cloud security groups, ipset), use the removed lists:

```
https://jassi.example.com/edl/<token>/removed/ip.txt?since_hours=24
```

Example nightly unblock for an ipset-based Linux firewall:

```bash
TOKEN=...  BASE=https://jassi.example.com
curl -fsS "$BASE/edl/$TOKEN/removed/ip.txt?since_hours=25" | while read -r ip; do
  ipset del jassi-block "$ip" 2>/dev/null || true
done
curl -fsS "$BASE/edl/$TOKEN/ip.txt?min_severity=high&limit=200000" \
  | sed 's/^/add jassi-block /' | ipset restore -exist      # set type hash:net, maxelem 262144
```

Run it more often than `since_hours` (overlap is harmless — deleting an absent entry is a no-op).

**Urgent false positive** (e.g. a partner's IP got blocked): open the indicator → *Mark false
positive* or *Allowlist*. It is removed from Elasticsearch on the next output sync (default every
5 minutes; press *Sync now* for immediate effect) and from the EDL on the firewall's next refresh
(trigger a manual EDL refresh on the firewall to make it instant). Allowlist entries also stop
the indicator from coming back when a feed re-lists it.

### How removals reach your firewall

- **Pull EDL lists (`ip.txt`, `cidr.txt`, `domain.txt`, `url.txt`) are full replacements.**
  PAN-OS and FortiGate fetch the whole list on every refresh and replace the previous copy, so
  you never need to send an explicit "unblock". An indicator that expires, is allowlisted, is
  marked false positive/revoked, or whose score drops so it falls below the list's
  `min_severity` (or out of its `limit`) is simply absent from the next pull and is gone
  after the firewall's next refresh.
- **`removed/*.txt` lists are for push-style unblock automation only** (ipset, static address
  groups, cloud security groups, SOAR playbooks). They contain only the indicators whose
  **status changed** (expired, allowlisted, false positive, revoked) in the `since_hours` window,
  not indicators that merely fell below a severity threshold. Push-style setups should also
  reconcile against the full list periodically, as in the ipset example above.
- **Elasticsearch receives deletes.** Each output sync deletes the document of every indicator
  that changed and no longer qualifies (status, `min_severity`, `max_indicators`).
- **A full resync removes orphans.** *Full re-sync* on the Destinations page tags every document it writes
  with a new `jassi.sync_marker` and, once every batch has been accepted, deletes all documents
  in the index without that marker (`_delete_by_query`). That removes documents whose indicator
  was purged from the database or never qualifies any more. The run's stats show
  `orphans_deleted`. If Elasticsearch rejected any document, the cleanup is skipped (so nothing
  is lost) and the rejected indicators are re-sent on the next incremental sync. Do not point
  other writers at the Jassi index: a full resync deletes their documents too.

### Before you enable blocking

1. Add your own public ranges, partners, payment/SaaS providers and critical domains to the
   **Allowlist** (CIDR entries cover IPs, domain entries cover all sub-domains).
2. Run in **monitor mode** for a few days: SIEM output only, review the high/critical list.
3. Start firewall blocking with `min_severity=critical`, then move to `high`.

## Data retention and size

- Active indicators: as large as your TTLs make them (see volumes).
- Inactive indicators (expired, allowlisted, false positive, revoked) are kept `retention_days`
  (90) for search and audit, then purged by the maintenance job (every 30 min).
- Job history: `runs_retention_days` (30). Audit log: kept with the same retention policy.
- Check database size:
  `docker compose exec db psql -U jassi -d jassi -c "select pg_size_pretty(pg_database_size('jassi'))"`.
- Elasticsearch holds only what qualifies for that output (active, ≥ `min_severity`, ≤
  `max_indicators`); deletes are pushed, so the index does not grow forever.

## Monitoring

| What | How |
|---|---|
| Liveness | `GET /api/health` (no auth) — point Uptime Kuma / Nagios / your load balancer at it. |
| Containers | `docker compose ps` — `app` has a health check; `restart: unless-stopped` on all. |
| Sources | Dashboard → source health: last success, last count, last error per connector. |
| Jobs | Runs page: every connector, output, maintenance and DarkWatch job with stats or error. |
| Alerts | Notification channels (Slack/Teams/e-mail/webhook) with events `connector.error`, `ti.critical`, `darkweb.finding`. |
| Audit | Audit page: logins, setting changes, overrides, allowlist edits, token creation. |
| Logs | `docker compose logs -f app worker` (rotated: 5 × 20 MB per container). |

Warning signs: a source with no success for > 2 × its schedule; output `last_status=error`;
active indicator count growing every day without levelling off (TTL too long or a noisy source);
firewall list length near the device limit.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Installer: "cannot use Docker" | `sudo usermod -aG docker $USER`, log out/in, or `sudo ./install.sh`. |
| Installer: port in use | `./install.sh --port 9090`. |
| Not healthy after 180 s | `docker compose logs app db`. Usually: database volume from an older install with a different `.env` (restore the old `.env`), or low memory. |
| `password authentication failed` in logs | `.env` `POSTGRES_PASSWORD` differs from the one the volume was created with. Restore the original `.env`. |
| Stored API keys "cannot be decrypted" | `APP_SECRET` changed. Restore the original `.env`, or re-enter the keys in the UI. |
| Source shows `error` 401/403 | Wrong or expired API key — re-enter it on the source page and press *Test*. |
| Source shows `error` 429 | Free-tier rate limit. Increase the source's schedule interval (e.g. AbuseIPDB blacklist ≥ 360 min). |
| Elasticsearch output errors | Test the output: URL reachable *from the container* (use the service name or host IP, not `localhost`), credentials/API key privileges (docs/ELK.md), CA certificate or *verify off* for self-signed. |
| Firewall list empty | Check `min_severity` in the URL, token not revoked, indicators exist at that severity (Indicators page filter). |
| Firewall rejects the list | Over the device limit → lower `limit` or raise `min_severity`. |
| Worker not running jobs | `docker compose logs worker`; only one worker is active by design (advisory lock); `docker compose restart worker`. |
| UI shows a blank page | Hard refresh; `docker compose build --no-cache app && docker compose up -d`. |

Useful commands:

```bash
docker compose ps
docker compose logs -f --tail 100 app worker
docker compose restart worker
docker compose exec db psql -U jassi -d jassi
docker compose exec db psql -U jassi -d jassi -c "select status, severity, count(*) from iocs group by 1,2 order by 1,2"
```
