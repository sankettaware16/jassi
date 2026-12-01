import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update

from app.connectors.base import Indicator
from app.iocs.ingest import ingest
from app.iocs.lifecycle import run_maintenance
from app.models import IOC, AllowEntry, Run, Sighting
from tests.pipeline_fixtures import db, make_connector  # noqa: F401

NOW = datetime.now(timezone.utc)


def _ioc(db, type_, value) -> IOC:
    db.expire_all()
    return db.scalar(select(IOC).where(IOC.type == type_, IOC.value == value))


def test_dedupe_merge_and_stats(db):
    c = make_connector(db)
    t1, t2 = NOW - timedelta(days=3), NOW - timedelta(days=1)
    stats = ingest(db, c, [
        Indicator("ip", "45.1.1.1", confidence=60, categories=["scanner"], first_seen=t2, last_seen=t2),
        Indicator("ip", " 45.1.1[.]1 ", confidence=90, categories=["c2", "bogus"], first_seen=t1, last_seen=t1),
        Indicator("domain", "Evil.COM.", categories=["phishing"]),
        Indicator("ip", "not-an-ip"),
        Indicator("ip", "8.8.8.8"),
        Indicator("ip", "10.0.0.1"),
    ])
    assert stats["received"] == 6 and stats["invalid"] == 1 and stats["allowlisted"] == 2
    assert stats["valid"] == 3 and stats["unique"] == 2 and stats["new"] == 2
    ip = _ioc(db, "ip", "45.1.1.1")
    assert sorted(ip.categories) == ["c2", "scanner"]
    assert abs((ip.first_seen - t1).total_seconds()) < 1
    assert abs((ip.last_seen - t2).total_seconds()) < 1
    sg = db.scalar(select(Sighting).where(Sighting.ioc_id == ip.id))
    assert sg.confidence == 90
    assert ip.source_count == 1 and ip.score > 0 and ip.score_breakdown["sources"]
    assert _ioc(db, "ip", "8.8.8.8") is None


def test_second_source_corroborates_and_rescores(db):
    a, b = make_connector(db, "a", "B"), make_connector(db, "b", "C")
    ingest(db, a, [Indicator("ip", "45.2.2.2", confidence=80)])
    s1 = _ioc(db, "ip", "45.2.2.2").score
    st = ingest(db, b, [Indicator("ip", "45.2.2.2", confidence=80)])
    assert st["updated"] == 1 and st["new"] == 0
    ioc = _ioc(db, "ip", "45.2.2.2")
    assert ioc.source_count == 2 and ioc.score > s1
    assert db.scalar(select(func.count()).select_from(Sighting)) == 2


def test_new_critical_ids(db):
    a = make_connector(db, "a", "A")
    st = ingest(db, a, [Indicator("ip", "45.3.3.3", confidence=100, categories=["c2"])])
    ioc = _ioc(db, "ip", "45.3.3.3")
    assert ioc.severity == "critical" and st["new_critical_ids"] == [ioc.id]
    st = ingest(db, a, [Indicator("ip", "45.3.3.3", confidence=100, categories=["c2"])])
    assert st["new_critical_ids"] == []


def test_reactivation_and_fp_preserved(db):
    a = make_connector(db, "a", "A")
    ingest(db, a, [Indicator("ip", "45.4.4.4", confidence=90), Indicator("ip", "45.4.4.5", confidence=90)])
    db.execute(update(IOC).where(IOC.value == "45.4.4.4").values(status="expired"))
    db.execute(update(IOC).where(IOC.value == "45.4.4.5").values(status="false_positive"))
    db.commit()
    st = ingest(db, a, [Indicator("ip", "45.4.4.4", confidence=90), Indicator("ip", "45.4.4.5", confidence=90)])
    assert st["reactivated"] == 1
    assert _ioc(db, "ip", "45.4.4.4").status == "active"
    assert _ioc(db, "ip", "45.4.4.5").status == "false_positive"


def test_low_score_new_is_expired_not_active(db):
    e = make_connector(db, "weak", "E")
    ingest(db, e, [Indicator("ip", "45.5.5.5", confidence=20)])
    assert _ioc(db, "ip", "45.5.5.5").status == "expired"


def test_db_allowlist_marks_allowlisted(db):
    db.add(AllowEntry(type="domain", value="partner.example.com", reason="partner"))
    db.commit()
    a = make_connector(db)
    st = ingest(db, a, [Indicator("domain", "cdn.partner.example.com")])
    assert st["allowlisted"] == 1
    assert _ioc(db, "domain", "cdn.partner.example.com").status == "allowlisted"


def test_ingest_50k_performance(db):
    a, b = make_connector(db, "a", "B"), make_connector(db, "b", "C")
    items = [Indicator("ip", f"45.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}", confidence=80,
                       categories=["scanner"]) for i in range(50_000)]
    t0 = time.monotonic()
    st = ingest(db, a, items)
    first = time.monotonic() - t0
    assert st["new"] == 50_000
    t0 = time.monotonic()
    st = ingest(db, b, items[:25_000])
    assert st["updated"] == 25_000
    assert first < 30, f"50k ingest took {first:.1f}s"
    assert time.monotonic() - t0 < 30
    assert db.scalar(select(func.count()).select_from(IOC).where(IOC.source_count == 2)) == 25_000


def test_maintenance_expire_allowlist_purge(db):
    a = make_connector(db, "a", "A")
    old = NOW - timedelta(days=20)
    ingest(db, a, [
        Indicator("ip", "45.6.6.1", confidence=100, categories=["c2"], last_seen=old, first_seen=old),
        Indicator("ip", "45.6.6.2", confidence=100, categories=["c2"]),
        Indicator("domain", "keep.example.org", confidence=100, categories=["malware"]),
        Indicator("domain", "soon-allowed.example.net", confidence=100, categories=["malware"]),
    ])
    stale = _ioc(db, "ip", "45.6.6.1")
    gone = IOC(type="ip", value="45.6.6.9", first_seen=old, last_seen=old, status="revoked",
               status_changed_at=NOW - timedelta(days=200))
    db.add(gone)
    db.add(AllowEntry(type="domain", value="soon-allowed.example.net", reason="vendor"))
    db.add(AllowEntry(type="ip", value="45.9.9.9", expires_at=NOW - timedelta(hours=1)))
    db.add(Run(job="connector", ref_id=a.id, status="ok", started_at=NOW - timedelta(days=60)))
    db.commit()
    before = stale.updated_at
    stats = run_maintenance(db)
    assert stats["expired"] >= 1 and stats["allowlisted"] == 1
    assert stats["purged_iocs"] == 1 and stats["purged_runs"] == 1
    assert stats["allowlist_entries_expired"] == 1
    s = _ioc(db, "ip", "45.6.6.1")
    assert s.status == "expired" and s.updated_at > before and s.status_changed_at > before
    fresh = _ioc(db, "ip", "45.6.6.2")
    assert fresh.status == "active"
    assert abs((fresh.expires_at - (fresh.last_seen + timedelta(days=14))).total_seconds()) < 1
    assert _ioc(db, "domain", "soon-allowed.example.net").status == "allowlisted"
    assert _ioc(db, "ip", "45.6.6.9") is None
    db.execute(AllowEntry.__table__.delete())
    db.commit()
    stats = run_maintenance(db)
    assert stats["released"] == 1
    assert _ioc(db, "domain", "soon-allowed.example.net").status == "active"
