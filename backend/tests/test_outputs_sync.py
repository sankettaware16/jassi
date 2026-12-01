import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_outputs")

from datetime import datetime, timedelta, timezone  # noqa: E402

import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.db import SessionLocal, engine, init_db  # noqa: E402
from app.models import IOC, ConnectorRow, OutputRow, Sighting  # noqa: E402
from app.outputs import sync as sync_mod  # noqa: E402
from app.outputs.base import OUTPUT_REGISTRY, Output  # noqa: E402
from app.outputs.edl import edl_list, edl_removed  # noqa: E402
from app.outputs.sync import sync_output  # noqa: E402

NOW = datetime.now(timezone.utc)
PUSHES: list[tuple[list[dict], list[dict]]] = []
SETUPS: list[int] = []


class FakeOutput(Output):
    kind = "fake_test"
    fail = False

    def setup(self):
        SETUPS.append(1)

    def push(self, upserts, deletes):
        if FakeOutput.fail:
            raise RuntimeError("boom")
        PUSHES.append((upserts, deletes))
        return {"indexed": len(upserts), "deleted": len(deletes), "errors": 0}


OUTPUT_REGISTRY["fake_test"] = FakeOutput


@pytest.fixture()
def db():
    if not str(engine.url.database).startswith("jassi_"):
        pytest.skip("needs a dedicated jassi_* test database")
    init_db()
    with engine.begin() as c:
        c.execute(text("TRUNCATE iocs, sightings, connectors, outputs, enrichment_cache RESTART IDENTITY CASCADE"))
    PUSHES.clear()
    SETUPS.clear()
    FakeOutput.fail = False
    s = SessionLocal()
    yield s
    s.close()


def add_ioc(db, value, score, severity, type_="ip", status="active", override=None, changed=None, conn=None):
    ioc = IOC(type=type_, value=value, first_seen=NOW, last_seen=NOW, score=score, severity=severity,
              status=status, severity_override=override, source_count=1, categories=["c2"], tags=[],
              score_breakdown={}, status_changed_at=changed or NOW)
    db.add(ioc)
    db.flush()
    if conn is not None:
        db.add(Sighting(ioc_id=ioc.id, connector_id=conn.id, first_seen=NOW, last_seen=NOW, confidence=80,
                        categories=["c2"]))
    return ioc


def touch(db, ioc, **kw):
    for k, v in kw.items():
        setattr(ioc, k, v)
    ioc.updated_at = datetime.now(timezone.utc)
    db.commit()


def values(docs):
    return sorted(d["jassi"]["value"] for d in docs)


def all_ups():
    return [d for u, _ in PUSHES for d in u]


def all_dels():
    return [d for _, dl in PUSHES for d in dl]


def test_first_sync_qualification_sources_and_setup(db):
    conn = ConnectorRow(kind="urlhaus", name="URLhaus")
    db.add(conn)
    db.flush()
    add_ioc(db, "203.0.113.1", 90, "critical", conn=conn)
    add_ioc(db, "203.0.113.2", 50, "medium")
    add_ioc(db, "203.0.113.3", 30, "low", override="high")
    add_ioc(db, "203.0.113.4", 95, "critical", status="expired")
    out = OutputRow(kind="fake_test", name="t", min_severity="high", config={})
    db.add(out)
    db.commit()

    stats = sync_output(db, out)
    assert stats["ok"] and stats["full"] and SETUPS
    assert values(all_ups()) == ["203.0.113.1", "203.0.113.3"]
    assert values(all_dels()) == ["203.0.113.2", "203.0.113.4"]
    up = next(d for d in all_ups() if d["jassi"]["value"] == "203.0.113.1")
    assert up["jassi"]["sources"] == ["URLhaus"]
    db.refresh(out)
    assert out.last_status == "ok" and out.last_sync_at is not None and out.last_count == 4


def test_incremental_only_changed_and_status_change_becomes_delete(db):
    a = add_ioc(db, "198.51.100.1", 90, "critical")
    add_ioc(db, "198.51.100.2", 90, "critical")
    out = OutputRow(kind="fake_test", name="t", min_severity="high", config={})
    db.add(out)
    db.commit()
    sync_output(db, out)
    PUSHES.clear()
    SETUPS.clear()

    touch(db, a, status="false_positive")
    stats = sync_output(db, out)
    assert not stats["full"] and not SETUPS
    assert values(all_dels()) == ["198.51.100.1"] and all_ups() == []

    PUSHES.clear()
    assert sync_output(db, out)["upserts"] == 0 and all_dels() == []


def test_max_indicators_cap_and_cutoff_drift(db):
    iocs = [add_ioc(db, f"192.0.2.{i}", 70 + i, "high") for i in range(1, 6)]  # scores 71..75
    out = OutputRow(kind="fake_test", name="t", min_severity="high", config={"max_indicators": 3})
    db.add(out)
    db.commit()
    sync_output(db, out)
    assert values(all_ups()) == ["192.0.2.3", "192.0.2.4", "192.0.2.5"]
    assert values(all_dels()) == ["192.0.2.1", "192.0.2.2"]

    PUSHES.clear()
    new = add_ioc(db, "192.0.2.99", 99, "critical")
    touch(db, new)
    stats = sync_output(db, out)
    assert not stats["full"]
    assert "192.0.2.99" in values(all_ups())
    assert "192.0.2.3" in values(all_dels())  # pushed out of the top 3 without its own change

    PUSHES.clear()
    touch(db, new, status="expired")
    sync_output(db, out)
    assert "192.0.2.3" in values(all_ups())  # back in the top 3
    assert "192.0.2.99" in values(all_dels())
    assert len(iocs) == 5


def test_rule_change_forces_full_resync(db):
    add_ioc(db, "192.0.2.10", 50, "medium")
    out = OutputRow(kind="fake_test", name="t", min_severity="high", config={})
    db.add(out)
    db.commit()
    sync_output(db, out)
    PUSHES.clear()
    out.min_severity = "medium"
    db.commit()
    stats = sync_output(db, out)
    assert stats["full"] and values(all_ups()) == ["192.0.2.10"]


def test_failure_keeps_watermark_and_records_error(db):
    add_ioc(db, "192.0.2.20", 90, "critical")
    out = OutputRow(kind="fake_test", name="t", min_severity="high", config={})
    db.add(out)
    db.commit()
    FakeOutput.fail = True
    stats = sync_output(db, out)
    db.refresh(out)
    assert not stats["ok"] and out.last_status == "error" and "boom" in out.last_error
    assert out.last_sync_at is None


def test_batches_stream_by_id(db, monkeypatch):
    monkeypatch.setattr(sync_mod, "BATCH", 2)
    for i in range(5):
        add_ioc(db, f"192.0.2.{30 + i}", 90, "critical")
    out = OutputRow(kind="fake_test", name="t", min_severity="high", config={})
    db.add(out)
    db.commit()
    stats = sync_output(db, out)
    assert len(PUSHES) == 3 and stats["upserts"] == 5


def test_edl_lists(db):
    add_ioc(db, "203.0.113.10", 95, "critical")
    add_ioc(db, "203.0.113.11", 75, "high")
    add_ioc(db, "203.0.113.12", 50, "medium")
    add_ioc(db, "203.0.113.13", 40, "medium", override="critical")
    add_ioc(db, "198.51.100.0/24", 90, "critical", type_="cidr")
    add_ioc(db, "203.0.113.14", 90, "critical", status="expired", changed=NOW - timedelta(hours=2))
    add_ioc(db, "203.0.113.15", 90, "critical", status="allowlisted", changed=NOW - timedelta(hours=48))
    db.commit()
    assert edl_list(db, "ip") == ["203.0.113.10", "203.0.113.11", "203.0.113.13"]
    assert edl_list(db, "ip", "critical", limit=1) == ["203.0.113.10"]
    assert edl_list(db, "ip", "medium") == ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"]
    assert edl_list(db, "cidr") == ["198.51.100.0/24"]
    assert edl_removed(db, "ip") == ["203.0.113.14"]
    assert edl_removed(db, "ip", since_hours=72) == ["203.0.113.14", "203.0.113.15"]
    with pytest.raises(ValueError):
        edl_list(db, "hash")
