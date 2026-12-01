# Installing Jassi

## Requirements

| | Minimum | Recommended (10k+ new indicators/day) |
|---|---|---|
| CPU | 2 cores | 4 cores |
| RAM | 2 GB | 4 GB (8 GB with the trial Elasticsearch) |
| Disk | 10 GB | 40 GB SSD |
| OS | any 64-bit Linux with Docker; macOS/Windows with Docker Desktop | Ubuntu 22.04/24.04, Debian 12, RHEL/Rocky 9 |
| Software | Docker Engine 24+ with the compose v2 plugin (`docker compose`) | |
| Network | outbound HTTPS to the threat-intel sources; inbound to the web port for users | |

Jassi itself needs no other software on the host: Python, Node and PostgreSQL run inside
containers.

Install Docker if needed:

```bash
# Ubuntu / Debian
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER      # then log out and back in once
# Fedora / RHEL / Rocky
sudo dnf install -y dnf-plugins-core
sudo dnf config-manager --add-repo https://download.docker.com/linux/fedora/docker-ce.repo
sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo systemctl enable --now docker
```

## Install

```bash
git clone <this repository> jassi
cd jassi
./install.sh
```

The installer:

1. checks Docker, compose v2 and that your user may use Docker (and tells you exactly how to fix
   it if not);
2. checks RAM, disk and that the web port is free;
3. creates `.env` with a random database password and `APP_SECRET` (file mode 600);
4. builds the `jassi-ti:latest` image and starts `db`, `app` and `worker`;
5. waits until `/api/health` answers (up to 180 s) and prints the address.

Open the address and follow the **setup wizard**: create the admin account, paste your free API
keys (OTX, AbuseIPDB, VirusTotal, Shodan, Censys — all optional), choose sources, and connect
Elasticsearch. Keys are stored encrypted and never shown again.

Options:

| Option | Effect |
|---|---|
| `--with-elk` | also start a **trial** Elasticsearch + Kibana on this machine (no password, bound to 127.0.0.1). In the wizard use `http://elasticsearch:9200`. Kibana: `http://localhost:5601`. Not for production. |
| `--port N` | serve the web UI on port N (stored in `.env` as `JASSI_PORT`) |
| `--update` | `git pull` and rebuild, keeping all data |

## Configuration file (`.env`)

`.env` is created once by the installer; see `.env.example` for every setting. The important ones:

| Variable | Meaning |
|---|---|
| `APP_SECRET` | encrypts stored API keys and signs sessions. **Never change it** after first start. |
| `POSTGRES_PASSWORD` | database password; must match the existing database volume |
| `APP_BASE_URL` | the URL users type (used in links and notifications) |
| `JASSI_PORT`, `JASSI_BIND` | host port and interface (`127.0.0.1` when behind a local reverse proxy) |
| `COOKIE_SECURE` | `true` when served over HTTPS |
| `FORWARDED_ALLOW_IPS` | reverse-proxy addresses whose `X-Forwarded-*` headers are trusted |
| `PG_SHARED_BUFFERS`, `PG_EFFECTIVE_CACHE_SIZE` | PostgreSQL memory |

After editing `.env`: `docker compose up -d` (recreates changed containers).

**Back up `.env`.** Without it you cannot open the database or decrypt the stored API keys.

## Upgrade

```bash
cd jassi
./install.sh --update
```

This pulls the latest code, rebuilds the image (with fresh base images) and recreates the
containers. New tables are created automatically on start (`create_all`, idempotent); a release
that changes existing columns says so in its notes. Take a backup first (below) — upgrades are
designed to be safe, backups make them reversible.

## Backup and restore

Everything that matters is in PostgreSQL plus `.env`. Elasticsearch can always be rebuilt from
Jassi (Outputs → *Full resync*).

```bash
# Backup (online, consistent) — run from the jassi directory
mkdir -p backups
docker compose exec -T db pg_dump -U jassi -d jassi -Fc > backups/jassi-$(date +%F).dump
cp .env backups/env-$(date +%F)          # keep it private, it holds secrets
```

Daily backup with cron (keeps 14 days):

```cron
30 2 * * * cd /opt/jassi && docker compose exec -T db pg_dump -U jassi -d jassi -Fc > backups/jassi-$(date +\%F).dump && find backups -name 'jassi-*.dump' -mtime +14 -delete
```

Restore (same or a new machine):

```bash
cp backups/env-YYYY-MM-DD .env           # the .env that belongs to the backup
docker compose stop app worker 2>/dev/null || true
docker compose up -d db                  # start only the database
docker compose exec -T db pg_restore -U jassi -d jassi --clean --if-exists --no-owner < backups/jassi-YYYY-MM-DD.dump
./install.sh                             # builds if needed and starts everything
```

Then in the UI: Outputs → *Full resync* for each Elasticsearch output, so the SIEM matches the
restored database.

## HTTPS with a reverse proxy

Jassi serves plain HTTP on its port; put a TLS reverse proxy in front for production. Set in
`.env`:

```ini
JASSI_BIND=127.0.0.1          # only the proxy on this host can reach the app port
COOKIE_SECURE=true
FORWARDED_ALLOW_IPS=*         # safe because the port is bound to 127.0.0.1 only
APP_BASE_URL=https://jassi.example.com
```

then `docker compose up -d`.

### Caddy (automatic Let's Encrypt certificates)

```caddyfile
jassi.example.com {
    encode gzip
    reverse_proxy 127.0.0.1:8080
}
```

### nginx

```nginx
server {
    listen 443 ssl http2;
    server_name jassi.example.com;
    ssl_certificate     /etc/ssl/jassi/fullchain.pem;
    ssl_certificate_key /etc/ssl/jassi/privkey.pem;
    client_max_body_size 20m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
    }
}
server {
    listen 80;
    server_name jassi.example.com;
    return 301 https://$host$request_uri;
}
```

Firewalls that pull the EDL lists must reach the same HTTPS URL (e.g.
`https://jassi.example.com/edl/<token>/ip.txt`). If your firewalls cannot validate your
certificate, use a certificate from a public CA or import your internal CA on the firewall.

## Uninstall

```bash
./uninstall.sh            # stop and remove containers, keep data and .env
./uninstall.sh --purge    # also delete the database and trial Elasticsearch data (asks first)
```

Your own Elasticsearch/SIEM is never touched by uninstall.
