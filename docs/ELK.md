# Connecting Elasticsearch / ELK

Jassi pushes indicators to Elasticsearch with plain REST bulk requests, so the same output works
with **Elasticsearch 7.x, 8.x and 9.x**, the free Basic licence or any paid licence, self-managed
or Elastic Cloud (OpenSearch also accepts the documents). Documents use the ECS
`threat.indicator.*` fields, so Kibana and Elastic Security indicator-match rules work directly.

What Jassi does on the cluster:

- installs an index template named after the index (composable template on 7.8+, legacy below)
  and creates the index (default `jassi-threat-intel`);
- indexes one document per indicator with a deterministic `_id = sha1(type:value)` — repeated
  syncs update, never duplicate;
- **deletes** documents for indicators that expire, are allowlisted, or are marked false positive,
  so the index always equals the current block/detect list.

## 1. Create a least-privilege API key

In Kibana → **Dev Tools** (or with `curl` as a privileged user):

```json
POST /_security/api_key
{
  "name": "jassi-writer",
  "role_descriptors": {
    "jassi_writer": {
      "cluster": ["monitor", "manage_index_templates"],
      "indices": [
        {
          "names": ["jassi-threat-intel*"],
          "privileges": ["create_index", "view_index_metadata", "read", "write", "delete", "manage"]
        }
      ]
    }
  }
}
```

Copy the **`encoded`** value from the response (it is shown once). Kibana's UI works too:
*Stack Management → API keys → Create API key*, *Control security privileges* on, paste the
`role_descriptors` above.

If you change the index name in Jassi, change `jassi-threat-intel*` accordingly.

**ES 7.x without API keys / security disabled:** use Basic auth with a user that has an
equivalent role (Stack Management → Roles), or auth *none* for an unsecured trial cluster.
API keys need security enabled (default since 8.0; on 7.x enable `xpack.security.enabled` and
TLS on the HTTP layer).

## 2. Add the output in Jassi

UI → **Outputs → Add → Elasticsearch / ELK** (or the setup wizard step):

| Field | Value |
|---|---|
| Elasticsearch URL | `https://es.example.com:9200` — must be reachable **from the Jassi containers**. Do not use `localhost` (that is the container itself); use the DNS name or IP of the cluster. Elastic Cloud: the Elasticsearch endpoint URL. |
| Authentication | `api_key` (recommended), `basic`, or `none` |
| Password or API key | the `encoded` API key (or `id:key`), or the user's password |
| Verify TLS certificate | on. For a self-signed cluster paste its CA (e.g. ES 8 `config/certs/http_ca.crt`) in *CA certificate*; turn verification off only for throw-away tests |
| Index name | `jassi-threat-intel` |
| Minimum severity | e.g. `medium` for detection (the SIEM can take more than a firewall) |
| Max indicators | 0 = unlimited, or a cap (highest score kept) |

Press **Test** (checks the version, licence and privileges), **Save**, then **Sync now**. Later
syncs run on the schedule (default 5 minutes) and send only changes. **Full resync** re-pushes
everything (use after restoring a backup or changing the index).

**Trial cluster from `./install.sh --with-elk`:** URL `http://elasticsearch:9200`, auth `none`.
Kibana is at `http://localhost:5601` on the Jassi host. It has no security and is for evaluation
only — production should be your own secured cluster.

## 3. Document fields

| Field | Example |
|---|---|
| `@timestamp` | last change time |
| `event.kind` / `event.category` / `event.type` | `enrichment` / `threat` / `indicator` |
| `event.dataset` | `jassi.indicator` |
| `threat.feed.name` | `Jassi` |
| `threat.indicator.type` | `ipv4-addr`, `ipv6-addr`, `domain-name`, `url` |
| `threat.indicator.ip` | `203.0.113.7` (single IPs) |
| `threat.indicator.url.domain` / `.url.full` | `bad.example` / `http://bad.example/x.exe` |
| `threat.indicator.first_seen` / `.last_seen` / `.modified_at` | dates |
| `threat.indicator.confidence` | `High` / `Medium` / `Low` / `None` (from the score) |
| `threat.indicator.provider` | contributing sources, comma separated |
| `threat.indicator.marking.tlp` | `WHITE` |
| `jassi.score` / `jassi.severity` | `92` / `critical` |
| `jassi.sources` / `jassi.categories` / `jassi.source_count` | arrays / count |
| `jassi.cidr` | `198.51.100.0/24` (networks, mapped as `ip_range`) |
| `jassi.status`, `jassi.expires_at`, `labels.severity`, `tags` | |

## 4. One-click Kibana / Elastic Security setup

Set **Kibana URL** on the Elasticsearch destination (e.g. `https://kibana.example.com:5601`;
trial stack: `http://localhost:5601` from the host, `http://kibana:5601` from the Jassi
containers), save, then press **Set up Kibana** on the destination card (admins only; API:
`POST /api/outputs/{id}/kibana`). Jassi uses the same credentials and TLS settings as the
Elasticsearch output (basic or `ApiKey`), sends `kbn-xsrf: jassi`, and reports each step:

1. **Kibana status** — `GET /api/status`, shows the Kibana version.
2. **Data view** `Jassi threat intel` (id `jassi-threat-intel`) for `<index>*`, time field
   `@timestamp` (`/api/data_views` on 8.x+, saved-objects index-pattern on 7.x).
3. **Four indicator-match rules** (`threat_match`, free Basic licence), fixed `rule_id`s:
   `jassi-ip-match-source` (`source.ip` → `threat.indicator.ip`), `jassi-ip-match-destination`
   (`destination.ip` → `threat.indicator.ip`), `jassi-domain-match-dns` (`dns.question.name` →
   `threat.indicator.url.domain`), `jassi-url-match` (`url.full` → `threat.indicator.url.full`).
   Source indices `logs-*`, `filebeat-*`, `packetbeat-*`, `winlogbeat-*`; indicator query
   `jassi.status:active and jassi.severity:(critical or high)`; risk 73, severity high, every
   5 min, look-back `now-6m`, enabled, `threat_indicator_path: threat.indicator`.

Every step is idempotent: re-running reports *already present* for the data view and updates the
rules (`PUT`) to the current definition. A failing step (e.g. Security app disabled) does not
stop the others. If the alerts index is missing Jassi calls `POST /api/detection_engine/index`
once and retries. The Kibana user needs the Security *Rules* privilege (all) and data-view
management.

**Kibana must have `xpack.encryptedSavedObjects.encryptionKey` set** (32+ characters; env
`XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY` in Docker) or rule creation fails with HTTP 500
"missing encryption key" — Jassi shows that hint. The data view works without it.

If the one-click setup cannot run (no network path from Jassi to Kibana, restricted
privileges), create the same objects by hand as described in sections 5 and 6.

## 5. Kibana data view (manual)

*Stack Management → Data views → Create*: name `Jassi indicators`, index pattern
`jassi-threat-intel*`, timestamp field `@timestamp`. In Discover, useful filters:
`jassi.severity : "critical"`, `threat.indicator.type : "ipv4-addr"`, `jassi.categories : "c2"`.

## 6. Elastic Security indicator-match rule (manual)

*Security → Rules → Create new rule → Indicator match*:

- **Source** index patterns: your event data, e.g. `logs-*`, `filebeat-*`, `packetbeat-*`,
  `logs-panw*`.
- **Custom query** (events to check): `source.ip : * or destination.ip : *`
- **Indicator index patterns**: `jassi-threat-intel*`
- **Indicator index query**: `jassi.severity : ("critical" or "high") and threat.indicator.type : ("ipv4-addr" or "ipv6-addr")`
- **Indicator mapping** (OR between the two groups):
  - `source.ip` *MATCHES* `threat.indicator.ip`
  - `destination.ip` *MATCHES* `threat.indicator.ip`
- Severity: high (or use *severity override* from `jassi.severity`), risk score 73,
  run every 5 minutes, look-back 10 minutes.

Domain and URL rules work the same way:

| Event field | Indicator field | Indicator query |
|---|---|---|
| `dns.question.name` | `threat.indicator.url.domain` | `threat.indicator.type : "domain-name"` |
| `url.domain` / `destination.domain` | `threat.indicator.url.domain` | `threat.indicator.type : "domain-name"` |
| `url.full` | `threat.indicator.url.full` | `threat.indicator.type : "url"` |

The same rule as API JSON (`POST /api/detection_engine/rules` in Kibana, header
`kbn-xsrf: true`):

```json
{
  "type": "threat_match",
  "name": "Jassi - traffic to/from high-risk IP",
  "description": "Network event matched a Jassi high/critical indicator",
  "risk_score": 73,
  "severity": "high",
  "index": ["logs-*", "filebeat-*", "packetbeat-*"],
  "query": "source.ip : * or destination.ip : *",
  "threat_index": ["jassi-threat-intel*"],
  "threat_query": "jassi.severity : (\"critical\" or \"high\") and threat.indicator.type : (\"ipv4-addr\" or \"ipv6-addr\")",
  "threat_mapping": [
    {"entries": [{"field": "source.ip", "type": "mapping", "value": "threat.indicator.ip"}]},
    {"entries": [{"field": "destination.ip", "type": "mapping", "value": "threat.indicator.ip"}]}
  ],
  "threat_indicator_path": "threat.indicator",
  "interval": "5m",
  "from": "now-10m",
  "enabled": true
}
```

Because Jassi deletes indicators that leave the list, a rule never fires on an IP that was
unblocked or marked false positive.

**Networks (CIDR):** Spamhaus/DShield ranges are stored in `jassi.cidr` (`ip_range`) rather than
`threat.indicator.ip`, because indicator-match rules compare exact values. Enforce them on the
firewall (EDL `cidr.txt`) and query them ad hoc:
`GET jassi-threat-intel/_search {"query": {"term": {"jassi.cidr": "198.51.100.23"}}}` returns
every range containing that address.

## 7. Dashboard tips

- **Indicators by severity** — donut on `jassi.severity`.
- **New indicators over time** — date histogram on `threat.indicator.first_seen`, split by
  `threat.indicator.type`.
- **Top sources** — bar on `jassi.sources` (shows which feeds drive your list).
- **Top categories** — bar on `jassi.categories` (c2, botnet, phishing …).
- **Corroboration** — histogram of `jassi.source_count`; indicators with 3+ sources are your
  highest-confidence blocks.
- **Matches** — after enabling the rule, a table on `.alerts-security.alerts-*` filtered by
  `kibana.alert.rule.name : Jassi*`, split by `host.name` / `source.ip`.

## Troubleshooting

| Error in Jassi | Fix |
|---|---|
| connection refused / timeout | URL not reachable from the container; check firewall, use the host's IP, not `localhost`. |
| `security_exception` 401 | wrong key/password, or API key revoked/expired. |
| `security_exception` 403 `action [indices:admin/create]` | the key lacks `create_index` / `manage` on `jassi-threat-intel*` or `manage_index_templates`. |
| certificate verify failed | paste the cluster CA in *CA certificate*. |
| index exists with wrong mapping | delete the index in Kibana (or choose a new name), then **Full resync**. |
