"""Shared helpers for enrichment connectors: interactive-friendly HTTP and per-provider throttling."""
from __future__ import annotations

import threading
import time
from collections import deque

import httpx

from app.connectors.base import ConnectorError

VERDICTS = ("malicious", "suspicious", "clean", "unknown")


def get_json(http: httpx.Client, url: str, retries: int = 2, auth_hint: str = "", **kw) -> dict | None:
    """GET JSON; returns None on 404 (unknown to the provider). Short retries: enrichment is interactive."""
    host = httpx.URL(url).host
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            r = http.get(url, **kw)
        except httpx.HTTPError as e:
            last = e
            if attempt < retries:
                time.sleep(1 + attempt)
                continue
            break
        if r.status_code == 404:
            return None
        if r.status_code >= 500 and attempt < retries:
            time.sleep(1 + attempt)
            continue
        if r.status_code in (401, 403):
            raise ConnectorError(f"HTTP {r.status_code} from {host}: API key rejected or lacks access. {auth_hint}".strip())
        if r.status_code == 429:
            raise ConnectorError(f"HTTP 429 from {host}: rate limit / quota reached, try again later")
        if r.status_code >= 400:
            raise ConnectorError(f"HTTP {r.status_code} from {host}: {r.text[:200]}")
        try:
            return r.json()
        except ValueError as e:
            raise ConnectorError(f"{host} returned non-JSON response") from e
    raise ConnectorError(f"Network error contacting {host}: {type(last).__name__}")


def result(verdict: str, summary: str, link: str, details: dict | None = None, score: int | None = None) -> dict:
    out = {"verdict": verdict if verdict in VERDICTS else "unknown", "summary": summary,
           "details": details or {}, "link": link}
    if score is not None:
        out["score"] = int(score)
    return out


class Throttle:
    """Sliding-window limiter shared by all instances of a provider (free-tier quotas are per key)."""

    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.calls: deque[float] = deque()
        self.lock = threading.Lock()

    def acquire(self, per_minute: int | None = None, max_wait: float = 20.0) -> None:
        limit = max(1, per_minute or self.per_minute)
        while True:
            with self.lock:
                now = time.monotonic()
                while self.calls and now - self.calls[0] >= 60:
                    self.calls.popleft()
                if len(self.calls) < limit:
                    self.calls.append(now)
                    return
                wait = 60 - (now - self.calls[0]) + 0.05
            if wait > max_wait:
                raise ConnectorError(f"Local rate limit ({limit}/min, free tier): retry in {int(wait) + 1}s")
            time.sleep(wait)
