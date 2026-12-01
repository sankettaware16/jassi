"""Full resync orphan cleanup (jassi.sync_marker) and retry of ES-rejected documents, real DB + respx ES."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_orphans")

import json  # noqa: E402
from datetime import datetime, timezone  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.connectors.base import REGISTRY  # noqa: E402
from app.db import SessionLocal, engine, init_db  # noqa: E402
from app.models import IOC, OutputRow  # noqa: E402
from app.outputs.elasticsearch import MAPPINGS  # noqa: E402
from app.outputs.sync import MARKER_KEY, RETRY_KEY, sync_output  # noqa: E402

ES = "http://es.local:9200"
IDX = "jassi-threat-intel"
NOW = datetime.now(timezone.utc)


class FakeES:
    """Records bulk docs / delete_by_query bodies; rejects index ops for values in `reject`."""

    def __init__(self):
        self.docs: list[dict] = []
        self.deletes: list[str] = []
        self.dbq: list[dict] = []
        self.reject: set[str] = set()
        self.dbq_status = 200

    def bulk(self, request):
        lines = [json.loads(x) for x in request.content.decode().splitlines() if x.strip()]
        items, i = [], 0
        while i < len(lines):
            op, meta = next(iter(lines[i].items()))
            if op == "delete":
                self.deletes.append(meta["_id"])
                items.append({"delete": {"_id": meta["_id"], "status": 404}})
                i += 1
                continue
            doc = lines[i + 1]
            i += 2
            if doc["jassi"]["value"] in self.reject:
                items.append({op: {"_id": meta["_id"], "status": 400,
                                   "error": {"type": "mapper_parsing_exception", "reason": "bad"}}})
            else:
                self.docs.append(doc)
                items.append({op: {"_id": meta["_id"], "status": 201}})
        return httpx.Response(200, json={"errors": bool(self.reject), "items": items})

    def delete_by_query(self, request):
        self.dbq.append({"params": dict(request.url.params), "body": json.loads(request.content)})
        if self.dbq_status != 200:
            return httpx.Response(self.dbq_status, json={"error": {"type": "search_phase_execution_exception",
                                                                   "reason": "no"}})
        return httpx.Response(200, json={"deleted": 3, "version_conflicts": 0, "failures": []})


@pytest.fixture()
def db():
    if not str(engine.url.database).startswith("jassi_"):
        pytest.skip("needs a dedicated jassi_* test database")
    init_db()
    with engine.begin() as c:
        c.execute(text("TRUNCATE iocs, sightings, connectors, outputs, enrichment_cache RESTART IDENTITY CASCADE"))
    s = SessionLocal()
    yield s
    s.close()


@pytest.fixture()
def es():
    fake = FakeES()
    with respx.mock(assert_all_called=False) as r:
        r.get(f"{ES}/").respond(json={"cluster_name": "c", "version": {"number": "8.15.0"}})
        r.put(f"{ES}/_index_template/{IDX}").respond(json={"acknowledged": True})
        r.head(f"{ES}/{IDX}").respond(200)
        r.post(f"{ES}/_bulk").mock(side_effect=fake.bulk)
        r.post(f"{ES}/{IDX}/_refresh").respond(json={"_shards": {}})
        r.post(f"{ES}/{IDX}/_delete_by_query").mock(side_effect=fake.delete_by_query)
        yield fake


def add_ioc(db, value, severity="high", status="active"):
    ioc = IOC(type="ip", value=value, first_seen=NOW, last_seen=NOW, score=80, severity=severity,
              status=status, source_count=1, categories=["c2"], tags=[], score_breakdown={},
              status_changed_at=NOW)
    db.add(ioc)
    db.commit()
    return ioc


def touch(db, ioc, **kw):
    for k, v in kw.items():
        setattr(ioc, k, v)
    ioc.updated_at = datetime.now(timezone.utc)
    db.commit()


def es_out(db):
    out = OutputRow(kind="elasticsearch", name="es", min_severity="medium",
                    config={"url": ES, "auth": "none", "index": IDX})
    db.add(out)
    db.commit()
    return out


def test_template_maps_sync_marker():
    assert MAPPINGS["properties"]["jassi"]["properties"]["sync_marker"]["type"] == "keyword"


def test_full_resync_tags_docs_and_deletes_orphans_incremental_keeps_marker(db, es):
    a = add_ioc(db, "203.0.113.1")
    add_ioc(db, "203.0.113.2")
    add_ioc(db, "203.0.113.3", severity="low")  # never qualifies -> delete, and an orphan if present
    out = es_out(db)

    stats = sync_output(db, out, full=True)
    assert stats["ok"] and stats["indexed"] == 2 and stats["orphans_deleted"] == 3
    marker = out.config[MARKER_KEY]
    assert {d["jassi"]["sync_marker"] for d in es.docs} == {marker}
    assert len(es.dbq) == 1
    assert es.dbq[0]["params"]["conflicts"] == "proceed"
    assert es.dbq[0]["body"] == {"query": {"bool": {"must_not": [{"term": {"jassi.sync_marker": marker}}]}}}

    es.docs.clear()
    touch(db, a, score=95)
    stats = sync_output(db, out)
    assert stats["ok"] and not stats["full"] and "orphans_deleted" not in stats
    assert [d["jassi"]["value"] for d in es.docs] == ["203.0.113.1"]
    assert es.docs[0]["jassi"]["sync_marker"] == marker
    assert len(es.dbq) == 1  # incremental never deletes by query

    stats = sync_output(db, out, full=True)
    assert out.config[MARKER_KEY] != marker and len(es.dbq) == 2
    assert es.dbq[1]["body"]["query"]["bool"]["must_not"][0]["term"]["jassi.sync_marker"] == out.config[MARKER_KEY]


def test_rejected_docs_are_retried_and_block_orphan_cleanup(db, es):
    add_ioc(db, "203.0.113.1")
    bad = add_ioc(db, "203.0.113.2")
    out = es_out(db)
    es.reject = {"203.0.113.2"}

    stats = sync_output(db, out, full=True)
    assert not stats["ok"] and stats["errors"] == 1
    assert out.config[RETRY_KEY] == [bad.id]
    assert es.dbq == []  # a failed doc would carry the old marker: do not delete it as an orphan
    assert out.last_sync_at is not None

    # Next incremental: nothing changed, but the rejected IOC is re-sent; still rejected -> kept.
    es.docs.clear()
    stats = sync_output(db, out)
    assert stats["upserts"] == 1 and out.config[RETRY_KEY] == [bad.id]

    es.reject = set()
    stats = sync_output(db, out)
    assert stats["ok"] and [d["jassi"]["value"] for d in es.docs] == ["203.0.113.2"]
    assert RETRY_KEY not in out.config
    assert MARKER_KEY in out.config

    es.docs.clear()
    stats = sync_output(db, out)
    assert stats["upserts"] == 0 and es.docs == []


def test_orphan_cleanup_failure_reported_but_watermark_advances(db, es):
    add_ioc(db, "203.0.113.1")
    out = es_out(db)
    es.dbq_status = 400
    stats = sync_output(db, out, full=True)
    assert not stats["ok"] and stats["indexed"] == 1
    assert "orphan cleanup" in stats["error"]
    assert out.last_sync_at is not None and out.config.get(MARKER_KEY)


def test_threatfox_and_urlhaus_require_abusech_key():
    for kind in ("threatfox", "urlhaus"):
        cls = REGISTRY[kind]
        assert cls.requires_key and not cls.key_optional
        assert "https://auth.abuse.ch/" in cls.key_help
    assert "deprecated by abuse.ch" in REGISTRY["sslbl_ip"].description.lower()
