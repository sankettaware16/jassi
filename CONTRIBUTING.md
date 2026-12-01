# Contributing to Jassi

Thanks for your interest. Bug reports, new source connectors, documentation and fixes are all welcome.

## Ground rules

- **Free sources only.** A built-in connector must work with no key or a free-tier key, and must respect
  the source's rate limits.
- **Never break delivery.** A failing connector or output must not stop other jobs; every job records a
  `runs` row with stats or the error. Outputs must be idempotent (deterministic document ids).
- **Lifecycle is part of correctness.** Anything that leaves the block list (expired, allowlisted, false
  positive) must be removed downstream.
- **No secrets in the repo.** Never commit API keys, `.env` files or credentials, including in tests.
- Change [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) first when you change a module interface.

## Development setup

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), Node 20+, Docker.

```bash
# a throwaway PostgreSQL for the tests
docker run -d --name jassi-devdb -e POSTGRES_USER=jassi -e POSTGRES_PASSWORD=jassi -e POSTGRES_DB=jassi \\
  -p 127.0.0.1:55433:5432 postgres:16-alpine
# the tests use one database per module; create them once
for d in pipeline lifecycle api kibana darkwatch outputs orphans secreview; do
  docker exec jassi-devdb psql -U jassi -d jassi -c "create database jassi_$d"; done

cd backend && uv sync && uv run pytest -o addopts='' -q     # backend tests
cd frontend && npm install && npm run build                  # frontend build
```

Run the whole stack with `./install.sh`. A browser smoke test of the UI is in `frontend/e2e/smoke.py`
(`uvx --with playwright python frontend/e2e/smoke.py`, needs Chrome).

## Adding a source connector

1. Add a module under `backend/app/connectors/` implementing the connector contract in
   [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
2. Register it in the catalog with its reliability grade, free-tier limits and default schedule.
3. Add tests with recorded fixtures (no live network calls in tests).
4. Add a row to the sources table in the README.

## Pull requests

- Keep a PR focused on one change and describe what and why.
- Add or update tests; `pytest` and `npm run build` must pass.
- Use clear commit messages in the imperative mood (`Add X`, `Fix Y`).

## Reporting bugs and security issues

Open an issue for bugs and feature requests. For vulnerabilities see [SECURITY.md](SECURITY.md); do not open
a public issue.
