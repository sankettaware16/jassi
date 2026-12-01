"""Scheduler process: `python -m app.worker`. One active scheduler via a global pg advisory lock."""
from __future__ import annotations

import logging
import signal
import threading

from sqlalchemy import text

from app.db import SessionLocal, engine, init_db
from app.jobs import process_due, recover_stale, seed_defaults, shutdown

log = logging.getLogger("jassi.worker")

SCHEDULER_LOCK = 4242002
TICK_SECONDS = 30
LOCK_RETRY_SECONDS = 15

_stop = threading.Event()


def _handle_signal(signum, _frame) -> None:
    log.info("signal %s received, stopping", signum)
    _stop.set()


def _acquire_scheduler_lock():
    """Block (until stop) on the global scheduler lock; return the connection holding it."""
    while not _stop.is_set():
        conn = None
        try:
            conn = engine.connect()
            if conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": SCHEDULER_LOCK}).scalar():
                conn.commit()
                log.info("scheduler lock acquired; this worker is active")
                return conn
            conn.close()
            log.info("another worker is active; standing by")
        except Exception:
            log.exception("database not reachable; retrying")
            if conn is not None:
                conn.close()
        _stop.wait(LOCK_RETRY_SECONDS)
    return None


def _lock_alive(conn) -> bool:
    try:
        conn.execute(text("SELECT 1"))
        conn.commit()
        return True
    except Exception:
        return False


def _startup(recover: bool = True) -> None:
    db = SessionLocal()
    try:
        created = seed_defaults(db)
        if created:
            log.info("seeded %d default feed connectors", created)
        if not recover:  # re-acquired the lock: our own jobs may still be running
            return
        stale = recover_stale(db)
        if stale:
            log.info("marked %d interrupted runs as failed", stale)
    finally:
        db.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    while not _stop.is_set():
        try:
            init_db()
            break
        except Exception:
            log.exception("init_db failed; retrying")
            _stop.wait(LOCK_RETRY_SECONDS)
    recovered = False
    while not _stop.is_set():
        conn = _acquire_scheduler_lock()
        if conn is None:
            break
        try:
            _startup(recover=not recovered)
            recovered = True
            while not _stop.is_set():
                if not _lock_alive(conn):
                    log.warning("lost scheduler lock connection; re-acquiring")
                    break
                try:
                    started = process_due()
                    if started:
                        log.info("started jobs: %s", ", ".join(started))
                except Exception:
                    log.exception("scheduler tick failed")
                _stop.wait(TICK_SECONDS)
        finally:
            try:
                conn.close()
            except Exception:
                pass
    log.info("waiting for running jobs to finish")
    shutdown(wait=True)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
