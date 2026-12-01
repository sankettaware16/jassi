#!/usr/bin/env bash
# Jassi one-click install: checks Docker, writes .env with random secrets, builds and starts
# the stack, waits until it is healthy and prints the address. Everything else (admin account,
# API keys, sources, Elasticsearch connection) is done in the browser setup wizard.
#
#   ./install.sh                 install or start Jassi
#   ./install.sh --with-elk      also start a trial Elasticsearch + Kibana on this machine
#   ./install.sh --port 9090     serve the web UI on another port
#   ./install.sh --update        pull the latest code (git) and rebuild, keeping all data
set -euo pipefail
cd "$(dirname "$0")"

WITH_ELK=0
UPDATE=0
PORT=""
HEALTH_TIMEOUT=180

if [ -t 1 ]; then
  B=$'\033[1m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; C=$'\033[36m'; N=$'\033[0m'
else
  B=""; G=""; Y=""; R=""; C=""; N=""
fi
step() { printf '\n%s==>%s %s%s%s\n' "$C" "$N" "$B" "$*" "$N"; }
ok()   { printf '    %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '    %s!%s %s\n' "$Y" "$N" "$*"; }
die()  { printf '\n%sInstall stopped:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

usage() {
  sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --with-elk) WITH_ELK=1 ;;
    --update) UPDATE=1 ;;
    --port)
      [ $# -ge 2 ] || die "--port needs a number, e.g. --port 9090"
      PORT="$2"; shift ;;
    --port=*) PORT="${1#--port=}" ;;
    -h|--help) usage ;;
    *) die "unknown option '$1' (try ./install.sh --help)" ;;
  esac
  shift
done
if [ -n "$PORT" ]; then
  [[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] \
    || die "--port must be a number between 1 and 65535 (got '$PORT')"
fi

distro_hint() {
  local id=""
  [ -r /etc/os-release ] && id="$(. /etc/os-release && echo "${ID:-} ${ID_LIKE:-}")"
  case "$(uname -s) $id" in
    Darwin*) echo "    macOS:  install Docker Desktop from https://www.docker.com/products/docker-desktop/ and start it" ;;
    *ubuntu*|*debian*) echo "    Ubuntu/Debian:  curl -fsSL https://get.docker.com | sudo sh" ;;
    *fedora*|*rhel*|*centos*|*rocky*|*alma*) echo "    Fedora/RHEL/Rocky:  sudo dnf install -y dnf-plugins-core && sudo dnf config-manager --add-repo https://download.docker.com/linux/fedora/docker-ce.repo && sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin && sudo systemctl enable --now docker" ;;
    *arch*) echo "    Arch:  sudo pacman -S docker docker-compose && sudo systemctl enable --now docker" ;;
    *suse*) echo "    openSUSE:  sudo zypper install docker docker-compose && sudo systemctl enable --now docker" ;;
    *) echo "    See https://docs.docker.com/engine/install/ for your system" ;;
  esac
}

env_get() { [ -f .env ] && grep -E "^$1=" .env | tail -n1 | cut -d= -f2- || true; }
env_set() {
  local key="$1" value="$2"
  if grep -qE "^$key=" .env; then
    local tmp; tmp="$(mktemp)"
    awk -v k="$key" -v v="$value" 'BEGIN{FS=OFS="="} $1==k{print k "=" v; next} {print}' .env > "$tmp"
    cat "$tmp" > .env; rm -f "$tmp"
  else
    printf '%s=%s\n' "$key" "$value" >> .env
  fi
}
random_hex() {
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex 32
  else od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; fi
}
host_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')" || true
  fi
  [ -z "$ip" ] && { ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^(172\.1[7-9]\.|127\.|$)' | head -n1)" || true; }
  [ -z "$ip" ] && command -v ipconfig >/dev/null 2>&1 && ip="$(ipconfig getifaddr en0 2>/dev/null || true)"
  echo "${ip:-localhost}"
}
port_busy() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then ss -ltnH "sport = :$p" 2>/dev/null | grep -q . && return 0 || return 1; fi
  if command -v lsof >/dev/null 2>&1; then lsof -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1 && return 0 || return 1; fi
  (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && return 0 || return 1
}

printf '\n%s     ██╗ █████╗ ███████╗███████╗██╗\n     ██║██╔══██╗██╔════╝██╔════╝██║\n     ██║███████║███████╗███████╗██║\n██   ██║██╔══██║╚════██║╚════██║██║\n╚█████╔╝██║  ██║███████║███████║██║\n ╚════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝%s\n' "$R" "$N"
# one line from the films per run (Dhurandhar and Dhurandhar: The Revenge)
LINES=(
  "Ghayal hoon, isliye ghatak hoon.|Dhurandhar"
  "Agar tum logon ke patakhe khatam ho gaye ho, toh main dhamaka shuru karu.|Dhurandhar"
  "Hum mard hain, Jaskirat. Paida hone se marne tak, hamara farz hai ladna.|Dhurandhar"
  "Ghar ki yaad nahi aayi tujhe, Jassi?|Dhurandhar: The Revenge"
  "Hausla. Indhan. Badla.|Dhurandhar: The Revenge"
)
PICK="${LINES[RANDOM % ${#LINES[@]}]}"
printf '\n  %s"%s"%s  — %s\n  Undercover in hostile feeds. First-line intel, delivered quietly.\n\n' "$B" "${PICK%%|*}" "$N" "${PICK##*|}"
printf '%sJassi%s — threat intelligence pipeline + DarkWatch · installer\n' "$B" "$N"

step "Checking Docker"
command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install it, then run ./install.sh again:
$(distro_hint)"
ok "docker found ($(docker --version 2>/dev/null | sed 's/^Docker version //'))"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 ('docker compose') is missing.
    Ubuntu/Debian:  sudo apt-get install -y docker-compose-plugin   (or docker-compose-v2)
    Fedora/RHEL:    sudo dnf install -y docker-compose-plugin
    Docker Desktop includes it. The old 'docker-compose' v1 is not supported."
ok "compose $(docker compose version --short 2>/dev/null)"
if ! docker info >/dev/null 2>&1; then
  if [ "$(id -u)" -ne 0 ]; then
    die "Docker is installed but user '$(id -un)' cannot use it. Either:
    1) add yourself to the docker group:  sudo usermod -aG docker $(id -un)
       then log out and back in (or run: newgrp docker) and run ./install.sh again, or
    2) run the installer with sudo:  sudo ./install.sh
    If Docker itself is stopped:  sudo systemctl enable --now docker   (macOS: open Docker Desktop)"
  fi
  die "the Docker service is not running. Start it:  sudo systemctl enable --now docker   (macOS: open Docker Desktop)"
fi
ok "Docker daemon reachable"

step "Checking this machine"
mem_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
need_gb=2; [ "$WITH_ELK" -eq 1 ] && need_gb=6
if [ "${mem_kb:-0}" -gt 0 ]; then
  mem_gb=$(( mem_kb / 1024 / 1024 ))
  if [ $(( mem_kb / 1024 )) -lt $(( need_gb * 1000 )) ]; then
    warn "only ${mem_gb} GB RAM; ${need_gb} GB or more is recommended$([ "$WITH_ELK" -eq 1 ] && echo ' with the trial Elasticsearch')"
  else ok "${mem_gb} GB RAM"; fi
fi
free_gb="$(df -Pk . 2>/dev/null | awk 'NR==2 {print int($4/1024/1024)}')"
if [ -n "$free_gb" ]; then
  if [ "$free_gb" -lt 5 ]; then warn "only ${free_gb} GB free disk; 10 GB or more is recommended"
  else ok "${free_gb} GB free disk"; fi
fi

step "Configuration (.env)"
if [ ! -f .env ]; then
  if docker volume inspect jassi_jassi-db >/dev/null 2>&1; then
    die "a Jassi database volume (jassi_jassi-db) already exists but .env is missing.
    Restore your backed-up .env (it holds the database password and APP_SECRET) and run again.
    Only if that data is disposable: ./uninstall.sh --purge, then ./install.sh"
  fi
  [ -f .env.example ] || die ".env.example is missing — is this a complete Jassi checkout?"
  (umask 077 && cp .env.example .env)  # never world-readable, not even briefly
  chmod 600 .env
  env_set APP_SECRET "$(random_hex)"
  env_set POSTGRES_PASSWORD "$(random_hex)"
  use_port="${PORT:-8080}"
  env_set JASSI_PORT "$use_port"
  env_set APP_BASE_URL "http://$(host_ip):$use_port"
  ok "created .env with random secrets (keep a backup of it somewhere safe)"
else
  chmod 600 .env 2>/dev/null || true
  [ -n "$(env_get APP_SECRET)" ] || env_set APP_SECRET "$(random_hex)"
  [ -n "$(env_get POSTGRES_PASSWORD)" ] || die ".env has no POSTGRES_PASSWORD; restore it from your backup"
  if [ -n "$PORT" ] && [ "$PORT" != "$(env_get JASSI_PORT)" ]; then
    old_port="$(env_get JASSI_PORT)"
    env_set JASSI_PORT "$PORT"
    base="$(env_get APP_BASE_URL)"
    if [ -n "$old_port" ] && [[ "$base" == *":$old_port" ]]; then env_set APP_BASE_URL "${base%:"$old_port"}:$PORT"; fi
  fi
  ok "using existing .env"
fi
if [ "$WITH_ELK" -eq 1 ]; then
  env_set COMPOSE_PROFILES elk
  ok "trial Elasticsearch + Kibana enabled (COMPOSE_PROFILES=elk)"
fi
[ "$(env_get COMPOSE_PROFILES)" = "elk" ] && WITH_ELK=1
JASSI_PORT="$(env_get JASSI_PORT)"; JASSI_PORT="${JASSI_PORT:-8080}"
APP_BASE_URL="$(env_get APP_BASE_URL)"

running_app="$(docker compose ps -q app 2>/dev/null || true)"
if [ -z "$running_app" ]; then
  port_busy "$JASSI_PORT" && die "port $JASSI_PORT is already used by another program.
    Pick another one:  ./install.sh --port 9090"
  ok "port $JASSI_PORT is free"
  if [ "$WITH_ELK" -eq 1 ] && [ -z "$(docker compose ps -q elasticsearch 2>/dev/null || true)" ]; then
    for p in 9200 5601; do
      port_busy "$p" && die "port $p (trial Elasticsearch/Kibana) is already in use. Stop that program, or install without --with-elk and connect your existing Elasticsearch in the UI."
    done
    ok "ports 9200 and 5601 are free"
  fi
else
  ok "Jassi is already running — it will be updated in place"
fi

if [ "$UPDATE" -eq 1 ]; then
  step "Updating the code"
  if [ -d .git ] && command -v git >/dev/null 2>&1; then
    git pull --ff-only || die "git pull failed (local changes?). Resolve it, then run ./install.sh --update again."
    ok "code updated to $(git rev-parse --short HEAD)"
  else
    warn "not a git checkout — rebuilding the code that is here"
  fi
fi

step "Building Jassi (the first build takes a few minutes)"
if [ "$UPDATE" -eq 1 ]; then
  docker compose build --pull app || die "the build failed — see the messages above"
else
  docker compose build app || die "the build failed — see the messages above"
fi
ok "image jassi-ti:latest built"

step "Starting services"
docker compose up -d --remove-orphans || die "could not start the services. Logs: docker compose logs --tail 100"
ok "containers started"

step "Waiting for Jassi to become healthy (up to ${HEALTH_TIMEOUT}s)"
health_ok() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 4 "http://127.0.0.1:${JASSI_PORT}/api/health" >/dev/null 2>&1
  else
    docker compose exec -T app python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=4)" >/dev/null 2>&1
  fi
}
waited=0
until health_ok; do
  if [ "$waited" -ge "$HEALTH_TIMEOUT" ]; then
    printf '\n'; docker compose ps; printf '\n'; docker compose logs --tail 60 app worker db || true
    die "Jassi did not become healthy within ${HEALTH_TIMEOUT}s. The logs above show why.
    Retry with ./install.sh, or ask for help with the output of: docker compose logs app"
  fi
  printf '.'; sleep 3; waited=$(( waited + 3 ))
done
printf '\n'; ok "Jassi is healthy"

if [ "$WITH_ELK" -eq 1 ]; then
  step "Waiting for the trial Elasticsearch (up to 120s)"
  waited=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q elasticsearch)" 2>/dev/null)" = "healthy" ]; do
    if [ "$waited" -ge 120 ]; then printf '\n'; warn "Elasticsearch is still starting; check later with: docker compose ps"; break; fi
    printf '.'; sleep 3; waited=$(( waited + 3 ))
  done
  printf '\n'
fi

printf '\n%s%sJassi is in position. Intel starts flowing once you turn on sources.%s\n\n' "$G" "$B" "$N"
printf '  Open:        %s%s%s\n' "$B" "${APP_BASE_URL:-http://localhost:$JASSI_PORT}" "$N"
printf '  On this PC:  http://localhost:%s\n\n' "$JASSI_PORT"
printf '  Next step: open it in your browser and follow the setup wizard\n'
printf '  (create the admin account, add your free API keys, turn on sources, connect your SIEM).\n'
if [ "$WITH_ELK" -eq 1 ]; then
  printf '\n  %sTrial Elasticsearch + Kibana (this machine only, no password — not for production):%s\n' "$B" "$N"
  printf '    In the wizard, Elasticsearch URL:  %shttp://elasticsearch:9200%s  (no username/API key)\n' "$B" "$N"
  printf '    Kibana in your browser:            http://localhost:5601\n'
  printf '    Elasticsearch from this PC:        http://localhost:9200\n'
fi
printf '\n  Status: docker compose ps · Logs: docker compose logs -f app worker · Stop: ./uninstall.sh\n'
printf '  Back up .env — it holds the database password and the key that protects your API keys.\n'
