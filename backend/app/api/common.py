"""Shared API helpers: serialisation, pagination, registries, connector/output testing."""
from __future__ import annotations

import concurrent.futures
from datetime import datetime, timezone

from fastapi import HTTPException

VERSION = "1.0.0"
SEVERITIES = ["critical", "high", "medium", "low", "info"]
IOC_TYPES = ["ip", "cidr", "domain", "url"]
IOC_STATUSES = ["active", "expired", "allowlisted", "false_positive", "revoked"]
RELIABILITIES = ["A", "B", "C", "D", "E"]
TEST_TIMEOUT = 30.0

_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="jassi-test")


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def page_args(page: int, page_size: int, max_size: int = 500) -> tuple[int, int]:
    page = max(1, page)
    page_size = max(1, min(max_size, page_size))
    return (page - 1) * page_size, page_size


def like_escape(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def connector_registry() -> dict:
    import app.connectors  # noqa: F401  (fills the registry)
    from app.connectors.base import REGISTRY
    return REGISTRY


def output_registry() -> dict:
    import app.outputs  # noqa: F401  (fills the registry)
    from app.outputs.base import OUTPUT_REGISTRY
    return OUTPUT_REGISTRY


def check_config(config) -> dict:
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise HTTPException(422, "config must be an object")
    if len(str(config)) > 16384:
        raise HTTPException(422, "config is too large")
    return config


def run_plugin_test(cls, config: dict, secret: str | None) -> dict:
    """Instantiate a connector/output class and run its test() within TEST_TIMEOUT seconds."""
    from app.connectors.base import make_http

    def _do() -> tuple[bool, str]:
        with make_http(timeout=TEST_TIMEOUT) as http:
            return cls(config, secret, http).test()

    fut = _pool.submit(_do)
    try:
        ok, msg = fut.result(timeout=TEST_TIMEOUT + 5)
        return {"ok": bool(ok), "message": str(msg)[:1000]}
    except concurrent.futures.TimeoutError:
        return {"ok": False, "message": f"Test timed out after {int(TEST_TIMEOUT)} s"}
    except Exception as e:  # connector errors are shown to the operator
        return {"ok": False, "message": (str(e) or e.__class__.__name__)[:1000]}


def run_row(r, ref_name: str | None = None) -> dict:
    return {
        "id": r.id, "job": r.job, "ref_id": r.ref_id, "ref_name": ref_name,
        "started_at": iso(r.started_at), "finished_at": iso(r.finished_at), "status": r.status,
        "stats": r.stats or {}, "error": r.error,
    }
