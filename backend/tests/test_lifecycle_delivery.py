"""End-to-end lifecycle → delivery: anything leaving the block list is deleted from Elasticsearch
on the next incremental sync and shows up in the EDL removed list (real DB, respx-mocked ES)."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_lifecycle")

import json  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from types import SimpleNamespace  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.api.iocs import IocPatch, patch_ioc  # noqa: E402
from app.db import SessionLocal, engine, init_db  # noqa: E402
from app.iocs.ingest import ingest  # noqa: E402
from app.iocs.lifecycle import allowlist_sweep, expire, run_maintenance  # noqa: E402
from app.connectors.base import Indicator  # noqa: E402
from app.models import IOC, AllowEntry, ConnectorRow, OutputRow  # noqa: E402
from app.outputs.edl import edl_removed  # noqa: E402
from app.outputs.sync import sync_output  # noqa: E402
from app.settings_store import get_all  # noqa: E402

ES = "http://es.test:9200"
BULK: list[tuple[str, str]] = []  # (op, _id) in arrival order


@pytest.fixture()
def db():
    if not str(engine.url.database).startswith("jassi_"):
        pytest.skip("needs a dedicated jassi_* test database")
    init_db()
    with engine.begin() as c:
        c.execute(text("TRUNCATE iocs, sightings, connectors, outputs, allowlist, runs, settings "
                       "RESTART IDENTITY CASCADE"))
    BULK.clear()
    s = SessionLocal()
    yield s
    s.rollback()
    s.close()


def _bulk(request: httpx.Request) -> httpx.Response:
    lines = [json.loads(x) for x in request.content.decode().splitlines() if x.strip()]
    items = []
    i = 0
    while i < len(lines):
        op, meta = next(iter(lines[i].items()))
        BULK.append((op, meta["_id"]))
        items.append({op: {"_id": meta["_id"], "status": 200 if op == "delete" else 201}})
        i += 1 if op == "delete" else 2
    return httpx.Response(200, json={"errors": False, "items": items})


def _mock_es():
    respx.get(f"{ES}/").respond(json={"cluster_name": "t", "version": {"number": "8.15.0"}})
    respx.put(f"{ES}/_index_template/jassi-threat-intel").respond(json={"acknowledged": True})
    respx.head(f"{ES}/jassi-threat-intel").respond(200)
    respx.post(f"{ES}/_bulk").mock(side_effect=_bulk)
    respx.post(f"{ES}/jassi-threat-intel/_refresh").respond(json={})
    respx.post(f"{ES}/jassi-threat-intel/_delete_by_query").respond(json={"deleted": 0, "failures": []})


def _deleted_values(db, since: int) -> set[str]:
    from app.outputs.base import doc_id

    by_id = {doc_id(t, v): v for t, v in db.execute(text("SELECT type, value FROM iocs"))}
    return {by_id[i] for op, i in BULK[since:] if op == "delete"}


@respx.mock
def test_expired_allowlisted_false_positive_are_deleted_and_listed_removed(db):
    _mock_es()
    conn = ConnectorRow(kind="test", name="feed", reliability="A", enabled=True, config={})
    out = OutputRow(kind="elasticsearch", name="es", enabled=True, min_severity="low",
                    config={"url": ES, "auth": "none"})
    db.add_all([conn, out])
    db.commit()
    now = datetime.now(timezone.utc)
    inds = [Indicator(type="ip", value=v, confidence=95, categories=["c2"], last_seen=now)
            for v in ("45.9.148.1", "45.9.148.2", "45.9.148.3", "45.9.148.4")]
    ingest(db, conn, inds)

    # Maintenance starts *before* the first sync and commits its expiry step *after* it: its
    # captured `now` is older than the sync watermark. The change must still be delivered.
    maint_now = datetime.now(timezone.utc)
    assert sync_output(db, out)["ok"]
    first = len(BULK)
    assert first == 4 and all(op == "index" for op, _ in BULK)

    db.execute(text("UPDATE iocs SET last_seen = now() - interval '30 days' WHERE value = '45.9.148.1'"))
    db.commit()
    assert expire(db, get_all(db), maint_now) == 1
    db.commit()

    db.add(AllowEntry(type="ip", value="45.9.148.2", reason="ours", created_by="t"))
    db.commit()
    assert allowlist_sweep(db, maint_now) == (1, 0)
    db.commit()

    fp = db.query(IOC).filter_by(value="45.9.148.3").one()
    patch_ioc(fp.id, IocPatch(status="false_positive"), db, SimpleNamespace(username="t"))

    db.refresh(out)
    res = sync_output(db, out)
    assert res["ok"], res
    assert _deleted_values(db, first) == {"45.9.148.1", "45.9.148.2", "45.9.148.3"}
    assert not [i for op, i in BULK[first:] if op == "index"]  # active IOC not re-pushed (no storm)
    assert sorted(edl_removed(db, "ip")) == ["45.9.148.1", "45.9.148.2", "45.9.148.3"]

    # A further sync with no changes pushes nothing; maintenance without changes bumps nothing.
    run_maintenance(db)
    db.refresh(out)
    mark = len(BULK)
    assert sync_output(db, out)["ok"]
    assert BULK[mark:] == []


@respx.mock
def test_ingest_batch_committed_after_sync_watermark_is_not_missed(db):
    """An ingest whose run-level `now` predates a concurrent sync must still be picked up."""
    _mock_es()
    conn = ConnectorRow(kind="test", name="feed", reliability="A", enabled=True, config={})
    out = OutputRow(kind="elasticsearch", name="es", enabled=True, min_severity="low",
                    config={"url": ES, "auth": "none"})
    db.add_all([conn, out])
    db.commit()
    ingest_now = datetime.now(timezone.utc) - timedelta(seconds=5)
    assert sync_output(db, out)["ok"]  # empty first (full) sync sets the watermark
    ingest(db, conn, [Indicator(type="ip", value="45.9.148.9", confidence=95, categories=["c2"])],
           now=ingest_now)
    db.refresh(out)
    mark = len(BULK)
    assert sync_output(db, out)["ok"]
    assert [op for op, _ in BULK[mark:]] == ["index"]
