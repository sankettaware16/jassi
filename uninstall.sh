#!/usr/bin/env bash
# Stop Jassi. Data (database, trial Elasticsearch) is kept unless --purge is given.
#
#   ./uninstall.sh             stop and remove the containers, keep all data and .env
#   ./uninstall.sh --purge     also DELETE the database and trial Elasticsearch data (asks first)
#   ./uninstall.sh --purge --yes   same, without asking (for scripts)
set -euo pipefail
cd "$(dirname "$0")"

PURGE=0
YES=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    --yes|-y) YES=1 ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'unknown option %s (try --help)\n' "$arg" >&2; exit 1 ;;
  esac
done

command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
  || { echo "Docker with compose v2 is needed to stop Jassi." >&2; exit 1; }

# compose refuses to parse without the secrets; give it placeholders when .env is gone
if [ ! -f .env ]; then
  export POSTGRES_PASSWORD=unused APP_SECRET=unused
fi

if [ "$PURGE" -eq 1 ]; then
  echo "This permanently deletes the Jassi database (all indicators, settings, API keys, users)"
  echo "and the trial Elasticsearch data. Your own Elasticsearch/SIEM is not touched."
  if [ "$YES" -ne 1 ]; then
    [ -t 0 ] || { echo "Refusing to purge without a terminal; add --yes to confirm." >&2; exit 1; }
    read -r -p "Type DELETE to confirm: " answer
    [ "$answer" = "DELETE" ] || { echo "Cancelled — nothing was deleted."; exit 1; }
  fi
  docker compose --profile elk down --volumes --remove-orphans
  docker image rm jassi-ti:latest >/dev/null 2>&1 || true
  echo "Jassi removed with its data. .env was kept; delete it yourself if you no longer need it."
else
  docker compose --profile elk down --remove-orphans
  echo "Jassi stopped. Data and .env are kept — run ./install.sh to start it again."
fi
