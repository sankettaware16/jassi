<h1 align="center">Jassi</h1>
<p align="center"><b>Open-source threat-intelligence pipeline and dark-web watch.</b><br>
Collect many free feeds, score by corroboration, keep the list clean, deliver to your SIEM and firewalls.</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-blue.svg">
  <img alt="Docker compose" src="https://img.shields.io/badge/install-docker%20compose-2496ED.svg">
  <a href="CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg"></a>
</p>

<p align="center"><img src="docs/jassi.jpg" alt="Jassi" width="420"></p>

![Jassi dashboard](docs/screenshots/dashboard.png)

Jassi collects malicious **IPs, networks (CIDR), domains and URLs** from many free threat-intel
sources, removes duplicates, scores every indicator by **how many independent sources report it**
(weighted by how trustworthy and how fresh each report is), decides a **severity**, keeps the list
clean over time (expiry, unblocking, retention), and delivers it to your **SIEM** (Elasticsearch /
ELK, any version 7.x, 8.x or 9.x, free or licensed), your **firewalls** (block lists) and
**webhooks**.

**Jassi DarkWatch** is the second product in the same install: it watches your organisation's
domains, e-mail addresses, brands and keywords on dark-web and leak sources (ransomware leak
sites, infostealer logs, onion search, look-alike domains, code leaks) and notifies you.

Everything is set up in the browser. One command installs it; no command line is needed after.

```bash
git clone https://github.com/sankettaware16/jassi.git && cd jassi && ./install.sh
```

Then open the address it prints and follow the setup wizard. Requires Docker with the compose plugin.

## Works out of the box, no API key needed

Right after install, Jassi starts collecting from these **10 free threat feeds with no account and no
key**. They are enabled by default, so the dashboard fills with real data before you configure anything.

| Feed | Indicators | What it lists |
|---|---|---|
| OpenPhish Community | URL | live phishing URLs |
| Phishing Army | domain | phishing domains |
| abuse.ch Feodo Tracker | IP | botnet command-and-control servers |
| Spamhaus DROP | CIDR | hijacked and criminal networks |
| Emerging Threats compromised IPs | IP | known compromised hosts |
| CINS Army | IP | poor-reputation attacking IPs |
| blocklist.de | IP | brute-force and attack sources |
| DShield top attacking networks | CIDR | the most active attacking /24 networks |
| Tor exit nodes | IP | anonymiser exits (scored lower on purpose) |
| Botvrij.eu | IP, domain | malware infrastructure |

**DarkWatch** also needs no key for its default sources: ransomware.live (ransomware leak-site victims),
Hudson Rock Cavalier (infostealer exposure), Ahmia (onion search) and crt.sh (look-alike certificates).

Add free keys later for more coverage: AbuseIPDB, AlienVault OTX, abuse.ch (URLhaus and ThreatFox),
VirusTotal, Shodan, Censys and MISP. See the full list under [Sources](#sources-built-in).

## Why "Jassi"?

> *"Ghayal hoon, isliye ghatak hoon."* — *Dhurandhar*
>
> *"Hum mard hain, Jaskirat. Paida hone se marne tak, hamara farz hai ladna."* — *Dhurandhar*
>
> *"Ghar ki yaad nahi aayi tujhe, Jassi?"* — *Dhurandhar: The Revenge*
>
> *"Hausla. Indhan. Badla."* — *Dhurandhar: The Revenge*

Jassi is the short name of Jaskirat Singh, the undercover agent in the film *Dhurandhar* who works
deep inside hostile territory and passes first-line intelligence back to India. This tool does the
same job for your network: it quietly collects from hostile sources (malware feeds, phishing lists,
ransomware leak sites) and hands you clean, scored, ready-to-act intelligence. The name is an
homage only; this project is independent and not affiliated with the film or its makers.

## How it differs from other tools

Tools such as [IntelOwl](https://github.com/intelowlproject/IntelOwl) answer "is *this* indicator
bad?" by enriching one observable or file on demand. Jassi answers "what should I *block* right now?":
it continuously builds a corroborated, self-expiring blocklist and pushes it to your SIEM and
firewalls. They complement each other.

## Screenshots

| Indicators | Indicator detail |
|---|---|
| ![Indicators](docs/screenshots/indicators.png) | ![Indicator detail](docs/screenshots/indicator-detail.png) |
| **Sources** | **Destinations** |
| ![Sources](docs/screenshots/sources.png) | ![Destinations](docs/screenshots/destinations.png) |
| **DarkWatch** | **Sign in** |
| ![DarkWatch](docs/screenshots/darkwatch.png) | ![Sign in](docs/screenshots/login.png) |

## Features

- **Many sources, one pipeline** — 15+ free feeds out of the box (abuse.ch, Spamhaus, OpenPhish,
  Emerging Threats, CINS, blocklist.de, Tor exits, DShield, AlienVault OTX, AbuseIPDB, MISP …)
  plus a generic connector for any text/CSV/JSON feed.
- **De-duplication** — indicators are normalised (defanged `hxxp`/`[.]`, case, trailing dots,
  IPv6 forms) and stored once; each source becomes a "sighting" of that indicator.
- **Explainable scoring** — every score shows which sources contributed and why.
- **Lifecycle management** — stale indicators expire automatically, re-sightings reactivate them,
  allowlisted and false-positive entries are pulled from every destination, old data is purged.
- **Safety allowlist** — private ranges, public DNS resolvers and critical domains are never
  delivered, even if a feed lists them. Add your own ranges and domains in the UI.
- **SIEM delivery** — Elasticsearch with ECS `threat.indicator.*` fields, ready for Elastic
  Security indicator-match rules and Kibana dashboards. Webhook and syslog outputs too.
- **Firewall block lists** — token-protected plain-text lists (Palo Alto EDL, FortiGate external
  threat feeds, pfSense/OPNsense, Check Point …) plus "removed" lists for automatic unblocking.
- **Enrichment** — look up any indicator in VirusTotal, Shodan, Censys, AbuseIPDB and OTX from the
  UI (cached 24 h to respect free-tier limits).
- **DarkWatch** — dark-web and leak monitoring with Slack, Teams, e-mail or webhook alerts.
- **Operations built in** — job history, connector health, audit log, admin/analyst roles,
  secrets encrypted at rest and never shown again after saving.

## Architecture

```
  Free TI sources                      Jassi (docker compose)                    Destinations
 ─────────────────            ─────────────────────────────────────────       ──────────────────
  abuse.ch feeds ──┐          worker (scheduler, one active)                   Elasticsearch / ELK
  Spamhaus DROP  ──┤           ├─ connectors ─► normalise ─► allowlist ──┐      (ECS threat.*)
  OpenPhish, ET  ──┤──fetch──► │                                         ▼              ▲
  OTX, AbuseIPDB ──┤           │          ingest: de-duplicate, sightings          │
  MISP, generic  ──┘           │                   │                               │
                               │                   ▼                               │
  Dark-web / leak ──search───► ├─ DarkWatch   score + severity ──► PostgreSQL ─────┤─► webhook / syslog
  sources                      │   findings ─► notifications         ▲   │         │
                               └─ maintenance: decay, expire, purge ─┘   │         └─► firewall EDL pull
                                                                         │             (block + removed)
                              app (API + web UI on :8080) ◄──────────────┘
                               setup wizard · dashboard · indicators · sources · outputs · DarkWatch
```

Three containers: `db` (PostgreSQL 16, the system of record), `app` (API + web UI) and `worker`
(runs the connectors, maintenance, outputs and DarkWatch scans). The SIEM is a destination — Jassi
works with any SIEM or none.

## Sources (built in)

| Source | Indicators | Key | Free-tier notes |
|---|---|---|---|
| AbuseIPDB blacklist | IP | free key | blacklist endpoint ~5 calls/day on free plan (up to 10k IPs each) |
| AlienVault OTX pulses | IP, domain, URL | free key | subscribed pulses, incremental |
| abuse.ch URLhaus | URL, domain | free abuse.ch Auth-Key | malware distribution URLs |
| abuse.ch Feodo Tracker | IP | none | botnet C2 servers |
| abuse.ch SSLBL | IP | none | deprecated by abuse.ch in 2025 (list now empty) — not enabled |
| abuse.ch ThreatFox | IP, domain, URL | free abuse.ch Auth-Key | required since 2025 |
| OpenPhish community | URL | none | phishing URLs |
| Spamhaus DROP/EDROP | CIDR | none | hijacked / criminal networks |
| Emerging Threats compromised | IP | none | compromised hosts |
| CINS Army | IP | none | poor-reputation IPs |
| blocklist.de | IP | none | brute-force / attack sources |
| Tor exit nodes | IP | none | anonymizer (lower score by design) |
| DShield block list | CIDR | none | top attacking /24 networks |
| Phishing Army | domain | none | phishing domains |
| Botvrij.eu | IP, domain | none | malware infrastructure |
| MISP | all | your instance | your own or community MISP |
| Generic feed | any | optional | any URL in text / CSV / JSON-lines |

Enrichment (on demand): VirusTotal (free key, 4 lookups/min, 500/day), Shodan (key; free
InternetDB fallback), Censys (free platform token), AbuseIPDB check (1,000/day), OTX.
DarkWatch: ransomware.live, Hudson Rock Cavalier (infostealers), Ahmia onion search, crt.sh
look-alike domains, GitHub code search (token optional), paste sites (best effort).

## How scoring works (in plain words)

1. Every source that reports an indicator adds **evidence**. Evidence is bigger when the source is
   reliable (grade A–E, editable per source), when the source itself is confident, and when the
   report is recent (it halves every 7 days for IPs, 14 for URLs, 30 for domains and networks).
2. Evidence is combined so that **each additional independent source raises the score**, but ten
   weak reports never equal certainty. Indicators reported by several sources get a small extra
   corroboration bonus (+4 per extra source, up to +12).
3. The kind of threat adjusts it: C2, botnet and ransomware +15, malware/exploit +10, phishing +8;
   Tor/anonymizer −10, proxy and spam −5.
4. The 0–100 score maps to a **severity**: critical ≥ 85, high ≥ 70, medium ≥ 45, low ≥ 20, else
   info. Thresholds are editable; an analyst can override any single indicator.

Each indicator page shows the full breakdown, so every decision can be explained.

## How the lifecycle works

- **Expire:** an indicator nobody has reported for a while expires (IPs 14 days, URLs 30, domains
  45, networks 60 — editable), or when its decayed score drops below 10.
- **Unblock:** expired, allowlisted and false-positive indicators are deleted from Elasticsearch on
  the next sync and appear on the firewall "removed" lists so automation can unblock them.
- **Reactivate:** if a source reports an expired indicator again, it comes back automatically.
- **Purge:** inactive indicators and old job history are deleted after 90 days (editable).
- **Caps:** each destination has a minimum severity and a maximum number of indicators (highest
  score first), so a firewall list never exceeds what the device can hold.

## Documentation

- [docs/INSTALL.md](docs/INSTALL.md) — requirements, install, upgrade, backup/restore, HTTPS
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — daily volumes, tuning, firewall limits, unblocking,
  monitoring, troubleshooting
- [docs/ELK.md](docs/ELK.md) — connect Elasticsearch 7/8/9, API key, Kibana, detection rules
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module contracts, data model, API
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, tests and pull requests
- [SECURITY.md](SECURITY.md) — how to report a vulnerability

## Quick reference

```bash
./install.sh                 # install / start (prints the URL)
./install.sh --with-elk      # also run a trial Elasticsearch + Kibana on this machine
./install.sh --port 9090     # use another web port
./install.sh --update        # pull the latest version and rebuild, keeping data
./uninstall.sh               # stop (data kept)   ·   ./uninstall.sh --purge  # delete everything
docker compose ps            # status             ·   docker compose logs -f app worker
```

## Development

```bash
# backend (needs a PostgreSQL; the tests create their own databases)
cd backend && uv sync && uv run uvicorn app.main:app --reload --port 8080
cd backend && uv run python -m app.worker        # scheduler
cd backend && uv run pytest -o addopts='' -q     # tests
# frontend
cd frontend && npm install && npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

Released under the [MIT License](LICENSE). Threat-intelligence feeds keep their own licences and
terms of use; check each source before redistributing its data.
