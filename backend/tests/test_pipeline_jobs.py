from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

import app.jobs as jobs
import app.notify
from app.connectors.base import Indicator
from app.models import IOC, ConnectorRow, OutputRow, Run
from tests.pipeline_fixtures import FAKE_DATA, db, make_connector  # noqa: F401

NOW = datetime.now(timezone.utc)


def _capture_notify(monkeypatch):
    calls = []
    monkeypatch.setattr(app.notify, "dispatch", lambda db, event, sev, title, body, data=None:
                        calls.append((event, sev, title)), raising=False)
    return calls


def test_run_connector_success_and_critical_notify(db, monkeypatch):
    calls = _capture_notify(monkeypatch)
    c = make_connector(db, "good", "A")
    FAKE_DATA["items"] = [Indicator("ip", "45.7.7.7", confidence=100, categories=["c2"]),
                          Indicator("url", "hxxp://evil[.]example[.]com/x", confidence=80)]
    res = jobs.run_connector(c.id)
    assert res["status"] == "ok" and res["stats"]["valid"] == 2
    db.expire_all()
    row = db.get(ConnectorRow, c.id)
    assert row.last_status == "ok" and row.last_count == 2 and row.last_success_at
    run = db.get(Run, res["run_id"])
    assert run.status == "ok" and run.finished_at and run.stats["new"] == 2
    assert calls and calls[0][0] == "ti.critical" and calls[0][1] == "critical"


def test_run_connector_error_recorded_and_notified(db, monkeypatch):
    calls = _capture_notify(monkeypatch)
    c = make_connector(db, "bad")
    FAKE_DATA["error"] = "boom " * 1000
    res = jobs.run_connector(c.id)
    assert res["status"] == "error" and len(res["error"]) <= 2000
    db.expire_all()
    row = db.get(ConnectorRow, c.id)
    assert row.last_status == "error" and "boom" in row.last_error
    assert calls[0][0] == "connector.error"


def test_run_connector_skips_enrichment_and_unknown(db):
    e = make_connector(db, "enr", kind="test_fake_enrich")
    assert jobs.run_connector(e.id)["stats"]["skipped"]
    u = make_connector(db, "gone", kind="no_such_kind")
    assert jobs.run_connector(u.id)["status"] == "error"
    assert jobs.run_connector(99999)["status"] == "error"


def test_queued_run_reused(db):
    c = make_connector(db)
    run = Run(job="connector", ref_id=c.id, status="queued")
    db.add(run)
    db.commit()
    res = jobs.run_connector(c.id, run.id)
    assert res["run_id"] == run.id and res["status"] == "ok"


def test_maintenance_and_missing_modules_never_raise(db):
    assert jobs.run_maintenance_job()["status"] == "ok"
    assert jobs.run_darkweb_job()["status"] in ("ok", "error")
    assert jobs.run_output(12345)["status"] == "error"


def test_due_jobs_selection(db):
    due_never = make_connector(db, "never")
    fresh = make_connector(db, "fresh", last_run_at=NOW - timedelta(minutes=5), schedule_minutes=60)
    stale = make_connector(db, "stale", last_run_at=NOW - timedelta(minutes=61), schedule_minutes=60)
    off = make_connector(db, "off")
    off.enabled = False
    make_connector(db, "enr", kind="test_fake_enrich")
    out_due = OutputRow(kind="webhook", name="o1", schedule_minutes=5)
    out_recent = OutputRow(kind="webhook", name="o2", schedule_minutes=5)
    db.add_all([out_due, out_recent])
    db.commit()
    db.add_all([
        Run(job="output", ref_id=out_recent.id, status="ok", started_at=NOW - timedelta(minutes=1)),
        Run(job="maintenance", status="ok", started_at=NOW - timedelta(minutes=10)),
        Run(job="connector", ref_id=off.id, status="queued"),
        Run(job="output", ref_id=out_recent.id, status="queued", stats={"full": True}),
    ])
    db.commit()
    due = jobs.due_jobs(db, NOW)
    keys = [(j, r) for j, r, _, _ in due]
    assert keys[:2] == [("connector", off.id), ("output", out_recent.id)]
    assert due[1][3] is True
    assert ("connector", due_never.id) in keys and ("connector", stale.id) in keys
    assert ("connector", fresh.id) not in keys
    assert ("output", out_due.id) in keys and keys.count(("output", out_recent.id)) == 1
    assert ("maintenance", None) not in keys and ("darkweb", None) in keys
    assert not any(j == "connector" and r not in (off.id, due_never.id, stale.id) for j, r in keys)


def test_process_due_runs_and_locks(db, monkeypatch):
    c = make_connector(db)
    FAKE_DATA["items"] = [Indicator("domain", "malware-host.example.org", confidence=90)]
    monkeypatch.setattr(jobs, "due_jobs", lambda d, now=None: [("connector", c.id, None, False)])
    started = jobs.process_due(wait=True)
    assert started == [f"connector:{c.id}"]
    assert db.scalar(select(func.count()).select_from(IOC)) == 1
    from app.db import engine
    from sqlalchemy import text
    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": jobs.lock_id(f"connector:{c.id}")})
        assert jobs.process_due(wait=True) == []
        conn.execute(text("SELECT pg_advisory_unlock_all()"))


def test_seed_defaults(db, monkeypatch):
    monkeypatch.setattr(jobs, "DEFAULT_FEEDS", ["test_fake_feed", "test_fake_enrich", "missing"])
    assert jobs.seed_defaults(db) == 1
    row = db.scalar(select(ConnectorRow))
    assert row.kind == "test_fake_feed" and row.enabled and row.reliability == "B"
    assert jobs.seed_defaults(db) == 0


def test_recover_stale(db):
    c = make_connector(db, last_status="running")
    db.add(Run(job="connector", ref_id=c.id, status="running"))
    db.commit()
    assert jobs.recover_stale(db) == 1
    db.expire_all()
    assert db.get(ConnectorRow, c.id).last_status == "error"


def test_run_output_delivery_failure_marks_run_error_and_notifies(db, monkeypatch):
    calls = _capture_notify(monkeypatch)
    o = OutputRow(kind="elasticsearch", name="dead-es", enabled=True, min_severity="low",
                  config={"url": "ftp://not-http", "auth": "none"})
    db.add(o)
    db.commit()
    res = jobs.run_output(o.id)
    assert res["status"] == "error" and "http" in res["error"]
    db.expire_all()
    assert db.get(OutputRow, o.id).last_status == "error"
    assert db.get(Run, res["run_id"]).status == "error"
    assert calls and calls[0][0] == "output.error"
