"""Job runners (connector, output, maintenance, darkweb), due-job selection and default seeding."""
from __future__ import annotations

import hashlib
import logging
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.db import SessionLocal, engine
from app.models import ConnectorRow, OutputRow, Run
from app.settings_store import get_setting

log = logging.getLogger(__name__)

MAX_ERROR = 2000
MAINTENANCE_MINUTES = 30
MAX_WORKERS = 4
JOBS = ("connector", "output", "maintenance", "darkweb")
DEFAULT_FEEDS = [
    "openphish", "urlhaus", "feodo_tracker", "spamhaus_drop",
    "et_compromised", "cins_army", "blocklist_de", "tor_exits", "dshield_block",
    "phishing_army", "botvrij",
]

_executor: ThreadPoolExecutor | None = None
_running: set[str] = set()
_running_lock = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _registry() -> dict:
    import app.connectors  # noqa: F401  (fills the registry)
    from app.connectors.base import REGISTRY

    return REGISTRY


def _notify(db: Session, event: str, severity: str, title: str, body: str, data: dict | None = None) -> None:
    try:
        from app.notify import dispatch

        dispatch(db, event, severity, title, body, data)
        db.commit()
    except Exception:
        db.rollback()
        log.exception("notification %s failed", event)


def _start_run(db: Session, job: str, ref_id: int | None, run_id: int | None) -> Run:
    run = db.get(Run, run_id) if run_id else None
    if run is None:
        run = Run(job=job, ref_id=ref_id)
        db.add(run)
    run.status = "running"
    run.started_at = _now()
    run.finished_at = None
    run.error = None
    db.commit()
    return run


def _finish_run(db: Session, run: Run, stats: dict | None, error: str | None) -> dict:
    run.status = "error" if error else "ok"
    run.stats = stats or {}
    run.error = error[:MAX_ERROR] if error else None
    run.finished_at = _now()
    db.commit()
    return {"run_id": run.id, "job": run.job, "ref_id": run.ref_id, "status": run.status,
            "stats": run.stats, "error": run.error}


def _fail_safely(db: Session, job: str, ref_id: int | None, run_id: int | None, exc: Exception) -> dict:
    log.exception("%s job %s failed", job, ref_id)
    try:
        db.rollback()
        run = db.get(Run, run_id) if run_id else None
        if run is None:
            run = Run(job=job, ref_id=ref_id, started_at=_now())
            db.add(run)
        return _finish_run(db, run, {}, f"{type(exc).__name__}: {exc}")
    except Exception:
        log.exception("could not record failed run")
        return {"run_id": run_id, "job": job, "ref_id": ref_id, "status": "error",
                "stats": {}, "error": str(exc)[:MAX_ERROR]}


def run_connector(connector_id: int, run_id: int | None = None) -> dict:
    """Fetch one feed connector and ingest its indicators. Never raises."""
    from app.connectors.base import ConnectorError, make_http
    from app.iocs.ingest import ingest
    from app.security import decrypt_secret

    db = SessionLocal()
    try:
        run = _start_run(db, "connector", connector_id, run_id)
        row = db.get(ConnectorRow, connector_id)
        if row is None:
            return _finish_run(db, run, {}, "connector not found")
        cls = _registry().get(row.kind)
        if cls is None:
            err = f"unknown connector kind '{row.kind}'"
            row.last_status, row.last_error = "error", err
            return _finish_run(db, run, {}, err)
        if cls.category != "feed":
            return _finish_run(db, run, {"skipped": f"{cls.category} connector (on demand)"}, None)
        row.last_run_at = _now()
        row.last_status = "running"
        db.commit()
        http = make_http()
        try:
            inst = cls(row.config or {}, decrypt_secret(row.secret_enc), http, state=row.state or {})
            stats = ingest(db, row, inst.fetch())
        except Exception as e:
            db.rollback()
            err = (str(e) if isinstance(e, ConnectorError) else f"{type(e).__name__}: {e}")[:MAX_ERROR]
            row = db.get(ConnectorRow, connector_id)
            row.last_status, row.last_error = "error", err
            result = _finish_run(db, run, {}, err)
            _notify(db, "connector.error", "high", f"Connector failed: {row.name}", err,
                    {"connector_id": row.id, "kind": row.kind})
            return result
        finally:
            http.close()
        row.last_status, row.last_error = "ok", None
        row.last_success_at = _now()
        row.last_count = stats.get("valid", 0)
        row.state = dict(inst.state)  # advance cursors only on success
        result = _finish_run(db, run, stats, None)
        crit = stats.get("new_critical_ids") or []
        if crit:
            _notify(db, "ti.critical", "critical",
                    f"{len(crit)} new critical indicator(s) from {row.name}",
                    f"{row.name} produced {len(crit)} new critical indicators "
                    f"({stats.get('new', 0)} new, {stats.get('valid', 0)} valid in this run).",
                    {"connector_id": row.id, "ioc_ids": crit})
        return result
    except Exception as e:
        return _fail_safely(db, "connector", connector_id, run_id, e)
    finally:
        db.close()


def run_output(output_id: int, full: bool = False, run_id: int | None = None) -> dict:
    """Sync one output (incremental, or full re-push). Never raises."""
    db = SessionLocal()
    try:
        run = _start_run(db, "output", output_id, run_id)
        row = db.get(OutputRow, output_id)
        if row is None:
            return _finish_run(db, run, {}, "output not found")
        try:
            from app.outputs.sync import sync_output

            stats = sync_output(db, row, full) or {}
        except Exception as e:
            db.rollback()
            err = f"{type(e).__name__}: {e}"[:MAX_ERROR]
            row = db.get(OutputRow, output_id)
            row.last_status, row.last_error = "error", err
            result = _finish_run(db, run, {"full": full}, err)
            _notify(db, "output.error", "high", f"Output sync failed: {row.name}", err,
                    {"output_id": row.id, "kind": row.kind})
            return result
        row = db.get(OutputRow, output_id)
        stats = {"full": full, **stats} if isinstance(stats, dict) else {"full": full}  # sync may force full
        err = stats.get("error")
        if err:  # sync_output reports delivery failures in stats instead of raising
            result = _finish_run(db, run, stats, str(err))
            if row is not None:
                _notify(db, "output.error", "high", f"Output sync failed: {row.name}", str(err)[:MAX_ERROR],
                        {"output_id": row.id, "kind": row.kind})
            return result
        if row is not None and row.last_status != "error":
            row.last_status, row.last_error = "ok", None
        return _finish_run(db, run, stats, None)
    except Exception as e:
        return _fail_safely(db, "output", output_id, run_id, e)
    finally:
        db.close()


def run_maintenance_job(run_id: int | None = None) -> dict:
    """Lifecycle maintenance (decay, expiry, allowlist sweep, purge). Never raises."""
    from app.iocs.lifecycle import run_maintenance

    db = SessionLocal()
    try:
        run = _start_run(db, "maintenance", None, run_id)
        try:
            stats = run_maintenance(db)
        except Exception as e:
            db.rollback()
            return _finish_run(db, run, {}, f"{type(e).__name__}: {e}")
        return _finish_run(db, run, stats, None)
    except Exception as e:
        return _fail_safely(db, "maintenance", None, run_id, e)
    finally:
        db.close()


def run_darkweb_job(run_id: int | None = None) -> dict:
    """DarkWatch scan over all enabled assets and darkweb connectors. Never raises."""
    db = SessionLocal()
    try:
        run = _start_run(db, "darkweb", None, run_id)
        try:
            from app.darkweb.scan import run_scan

            stats = run_scan(db) or {}
        except Exception as e:
            db.rollback()
            return _finish_run(db, run, {}, f"{type(e).__name__}: {e}")
        return _finish_run(db, run, stats if isinstance(stats, dict) else {}, None)
    except Exception as e:
        return _fail_safely(db, "darkweb", None, run_id, e)
    finally:
        db.close()


def seed_defaults(db: Session) -> int:
    """Create the keyless default feeds (enabled) when no connector exists yet. Commits.
    Returns the number of connectors created."""
    if db.scalar(select(func.count()).select_from(ConnectorRow)):
        return 0
    reg = _registry()
    n = 0
    for kind in DEFAULT_FEEDS:
        cls = reg.get(kind)
        if cls is None or cls.category != "feed" or (cls.requires_key and not cls.key_optional):
            continue
        db.add(ConnectorRow(
            kind=kind, name=cls.name or kind, enabled=True, config={},
            schedule_minutes=cls.default_schedule_minutes, reliability=cls.default_reliability,
        ))
        n += 1
    db.commit()
    return n


def recover_stale(db: Session) -> int:
    """Mark runs/connectors left 'running' by a dead worker as errors. Call at worker start."""
    n = db.execute(
        text("UPDATE runs SET status='error', finished_at=now(), error='interrupted (worker restarted)' "
             "WHERE status='running'")
    ).rowcount
    db.execute(text("UPDATE connectors SET last_status='error', "
                    "last_error='interrupted (worker restarted)' WHERE last_status='running'"))
    db.commit()
    return n


def due_jobs(db: Session, now: datetime | None = None) -> list[tuple[str, int | None, int | None, bool]]:
    """Jobs to start now as (job, ref_id, run_id, full). Queued manual runs come first."""
    now = now or _now()
    out: list[tuple[str, int | None, int | None, bool]] = []
    seen: set[tuple[str, int | None]] = set()
    for run in db.scalars(select(Run).where(Run.status == "queued").order_by(Run.id)):
        key = (run.job, run.ref_id)
        if run.job not in JOBS or key in seen:
            continue
        seen.add(key)
        out.append((run.job, run.ref_id, run.id, bool((run.stats or {}).get("full"))))

    reg = _registry()
    for row in db.scalars(select(ConnectorRow).where(ConnectorRow.enabled.is_(True)).order_by(ConnectorRow.id)):
        cls = reg.get(row.kind)
        if cls is None or cls.category != "feed" or ("connector", row.id) in seen:
            continue
        if row.last_run_at is None or row.last_run_at + timedelta(minutes=max(1, row.schedule_minutes)) <= now:
            out.append(("connector", row.id, None, False))
            seen.add(("connector", row.id))

    last = {
        (job, ref): ts for job, ref, ts in db.execute(
            select(Run.job, Run.ref_id, func.max(Run.started_at))
            .where(Run.job.in_(("output", "maintenance", "darkweb")), Run.status != "queued")
            .group_by(Run.job, Run.ref_id)
        ).all()
    }
    for row in db.scalars(select(OutputRow).where(OutputRow.enabled.is_(True)).order_by(OutputRow.id)):
        ts = last.get(("output", row.id))
        if ("output", row.id) not in seen and (
            ts is None or ts + timedelta(minutes=max(1, row.schedule_minutes)) <= now
        ):
            out.append(("output", row.id, None, False))
            seen.add(("output", row.id))
    ts = last.get(("maintenance", None))
    if ("maintenance", None) not in seen and (ts is None or ts + timedelta(minutes=MAINTENANCE_MINUTES) <= now):
        out.append(("maintenance", None, None, False))
    hours = float(get_setting(db, "darkweb_scan_hours") or 6)
    ts = last.get(("darkweb", None))
    if hours > 0 and ("darkweb", None) not in seen and (ts is None or ts + timedelta(hours=hours) <= now):
        out.append(("darkweb", None, None, False))
    return out


def job_key(job: str, ref_id: int | None) -> str:
    return f"{job}:{ref_id if ref_id is not None else '-'}"


def lock_id(key: str) -> int:
    return int.from_bytes(hashlib.sha1(f"jassi-job:{key}".encode()).digest()[:8], "big", signed=True)


def execute_job(job: str, ref_id: int | None, run_id: int | None = None, full: bool = False) -> dict:
    if job == "connector":
        return run_connector(ref_id, run_id)
    if job == "output":
        return run_output(ref_id, full, run_id)
    if job == "maintenance":
        return run_maintenance_job(run_id)
    if job == "darkweb":
        return run_darkweb_job(run_id)
    return {"status": "error", "error": f"unknown job {job}"}


def _locked_job(conn, key: str, job: str, ref_id, run_id, full) -> dict:
    try:
        return execute_job(job, ref_id, run_id, full)
    finally:
        try:
            conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": lock_id(key)})
            conn.commit()
        except Exception:
            log.exception("advisory unlock failed for %s", key)
        finally:
            conn.close()
            with _running_lock:
                _running.discard(key)


def _get_executor() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="jassi-job")
    return _executor


def shutdown(wait: bool = True) -> None:
    global _executor
    if _executor is not None:
        _executor.shutdown(wait=wait, cancel_futures=True)
        _executor = None


def process_due(
    now: datetime | None = None, executor: ThreadPoolExecutor | None = None, wait: bool = False
) -> list[str]:
    """Start every due job that is not already running (per-job pg advisory lock held on a
    dedicated connection for the job's lifetime) and return their keys ('connector:3', ...).
    wait=True blocks until the started jobs finish (tests, one-shot runs)."""
    executor = executor or _get_executor()
    db = SessionLocal()
    try:
        jobs = due_jobs(db, now)
    finally:
        db.close()
    started: list[str] = []
    futures: list[Future] = []
    for job, ref_id, run_id, full in jobs:
        key = job_key(job, ref_id)
        with _running_lock:
            if key in _running:
                continue
        conn = engine.connect()
        try:
            got = conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": lock_id(key)}).scalar()
            conn.commit()
        except Exception:
            conn.close()
            log.exception("advisory lock failed for %s", key)
            continue
        if not got:
            conn.close()
            continue
        with _running_lock:
            _running.add(key)
        futures.append(executor.submit(_locked_job, conn, key, job, ref_id, run_id, full))
        started.append(key)
    if wait:
        for f in futures:
            f.result()
    return started
