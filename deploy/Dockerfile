# syntax=docker/dockerfile:1
# Jassi image: one image for the API+UI (app) and the scheduler (worker).
# Stages: frontend (Vite build) -> backend (Python runtime, usable alone via --target backend)
#         -> runtime (backend + built UI, the default target).

ARG PYTHON_IMAGE=python:3.12-slim
ARG NODE_IMAGE=node:20-alpine
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.12.1

FROM ${UV_IMAGE} AS uv

FROM ${NODE_IMAGE} AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi
COPY frontend/ ./
RUN npm run build && test -f dist/index.html

FROM ${PYTHON_IMAGE} AS backend
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    PATH=/app/.venv/bin:$PATH \
    HOME=/home/jassi
COPY --from=uv /uv /bin/uv
RUN groupadd --system --gid 10001 jassi \
 && useradd --system --uid 10001 --gid jassi --home-dir /home/jassi --create-home --shell /usr/sbin/nologin jassi
WORKDIR /app
COPY backend/pyproject.toml backend/uv.lock* ./
RUN uv sync --no-dev --no-install-project
COPY backend/app ./app
# Code and UI stay root-owned (read-only for the runtime user); only HOME is writable.
RUN mkdir -p /app/app/static && chown -R jassi:jassi /home/jassi
USER jassi
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4).status == 200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--workers", "2"]

FROM backend AS runtime
COPY --from=frontend /src/dist/ /app/app/static/
