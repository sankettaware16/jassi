"""DarkWatch scan (upsert, dedupe, reopen, failure isolation) and notification routing / rate limit."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_darkwatch")

import json  # noqa: E402

import pytest  # noqa: E402
import respx  # noqa: E402
from sqlalchemy import delete, select  # noqa: E402

import app.connectors  # noqa: E402,F401
from app import notify  # noqa: E402
from app.connectors.base import REGISTRY, Connector, Finding  # noqa: E402
from app.darkweb.matching import fingerprint  # noqa: E402
from app.darkweb.scan import darkweb_kinds, run_scan, seed_darkweb_connectors  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import ConnectorRow, DwAsset, DwFinding, NotifyChannel  # noqa: E402
from app.notify.channels import Message, build_email, teams_payload  # noqa: E402
from app.security import encrypt_secret  # noqa: E402

SLACK = "https://hooks.slack.com/services/T000/B000/XXXX"
HOOK = "https://soar.example.net/hook"
STATE: dict = {"findings": [], "fail": False}


class FakeSource(Connector):
    kind = "dw_test_fake"
    name = "Fake"
    category = "darkweb"

    def search(self, assets):
        for f in STATE["findings"]:
            yield f


class BrokenSource(FakeSource):
    kind = "dw_test_broken"

    def search(self, assets):
        yield Finding("acmecorp.com", self.kind, "partial", None, "high", fingerprint(self.kind, "p"), {})
        raise RuntimeError("upstream exploded")


def mk(sev="critical", key="v1", material=None, value="acmecorp.com") -> Finding:
    data = {"k": key} | ({"_material": material} if material is not None else {})
    return Finding(value, "dw_test_fake", f"Victim {key}", "https://x/" + key, sev,
                   fingerprint("dw_test_fake", key, value), data)


@pytest.fixture()
def db():
    init_db()
    REGISTRY[FakeSource.kind] = FakeSource
    REGISTRY[BrokenSource.kind] = BrokenSource
    s = SessionLocal()
    for m in (DwFinding, DwAsset, NotifyChannel):
        s.execute(delete(m))
    s.execute(delete(ConnectorRow).where(ConnectorRow.kind.in_(darkweb_kinds())))
    s.commit()
    notify.reset_rate_limits()
    STATE.update(findings=[], fail=False)
    yield s
    s.rollback()
    s.close()
    REGISTRY.pop(FakeSource.kind, None)
    REGISTRY.pop(BrokenSource.kind, None)


def setup_world(db, sources=("dw_test_fake",), channels=True):
    db.add(DwAsset(kind="domain", value="acmecorp.com", enabled=True))
    db.add(DwAsset(kind="keyword", value="disabled-thing", enabled=False))
    for k in sources:
        db.add(ConnectorRow(kind=k, name=k, enabled=True, config={}, schedule_minutes=60,
                            reliability="C", last_status="never", last_count=0))
    if channels:
        db.add(NotifyChannel(kind="slack", name="sec", enabled=True, config={}, secret_enc=encrypt_secret(SLACK),
                             min_severity="high", events=["darkweb.finding"]))
        db.add(NotifyChannel(kind="webhook", name="soar", enabled=True, config={"url": HOOK},
                             min_severity="critical", events=["darkweb.finding", "ti.critical"]))
    db.commit()


@respx.mock
def test_scan_new_dedupe_and_reopen(db):
    slack = respx.post(SLACK).respond(200, text="ok")
    hook = respx.post(HOOK).respond(200)
    setup_world(db)
    STATE["findings"] = [mk("critical", "v1"), mk("medium", "v2"), mk("critical", "v1")]
    stats = run_scan(db)
    src = stats["sources"]["dw_test_fake"]
    assert src["findings"] == 2 and src["new"] == 2 and src["status"] == "ok"
    rows = {r.data["k"]: r for r in db.scalars(select(DwFinding))}
    asset = db.scalar(select(DwAsset).where(DwAsset.value == "acmecorp.com"))
    assert rows["v1"].asset_id == asset.id and rows["v1"].status == "new" and rows["v1"].notified_at
    assert rows["v2"].notified_at is None  # medium below both channel minimums
    assert slack.call_count == 1 and hook.call_count == 1
    payload = json.loads(hook.calls.last.request.content)
    assert payload["event"] == "darkweb.finding" and payload["severity"] == "critical"
    assert payload["data"]["asset"] == "acmecorp.com" and payload["data"]["source"] == "dw_test_fake"
    assert payload["data"]["url"] == "https://x/v1" and "Asset: acmecorp.com" in payload["body"]
    assert payload["link"].endswith(f"/darkweb?finding={rows['v1'].id}")

    # re-scan: nothing new, no alerts
    stats = run_scan(db)
    assert stats["sources"]["dw_test_fake"]["new"] == 0 and slack.call_count == 1

    # acknowledged stays acknowledged; resolved + unchanged stays resolved
    rows["v1"].status, rows["v2"].status = "acknowledged", "resolved"
    db.commit()
    run_scan(db)
    db.expire_all()
    assert db.get(DwFinding, rows["v1"].id).status == "acknowledged"
    assert db.get(DwFinding, rows["v2"].id).status == "resolved"

    # resolved + material change -> reopened and alerted
    STATE["findings"] = [mk("critical", "v2", material="bigger")]
    stats = run_scan(db)
    db.expire_all()
    assert stats["sources"]["dw_test_fake"]["reopened"] == 1
    assert db.get(DwFinding, rows["v2"].id).status == "new"
    assert slack.call_count == 2


@respx.mock
def test_failing_source_does_not_stop_others(db):
    respx.post(SLACK).respond(200)
    respx.post(HOOK).respond(500)  # failing channel must not break the scan
    setup_world(db, sources=("dw_test_broken", "dw_test_fake"))
    STATE["findings"] = [mk("critical", "ok1")]
    stats = run_scan(db)
    assert stats["sources"]["dw_test_broken"]["status"] == "error"
    assert "exploded" in stats["sources"]["dw_test_broken"]["error"]
    assert stats["sources"]["dw_test_fake"]["new"] == 1
    rows = {r.kind: r for r in db.scalars(select(ConnectorRow).where(ConnectorRow.kind.like("dw_test%")))}
    assert rows["dw_test_broken"].last_status == "error" and rows["dw_test_fake"].last_status == "ok"
    assert rows["dw_test_fake"].last_success_at is not None
    assert db.scalar(select(DwFinding).where(DwFinding.title == "partial")) is not None


class PartialSource(FakeSource):
    kind = "dw_test_partial"

    def search(self, assets):
        self.warnings.append("acmecorp: Network error contacting crt.sh: timed out")
        yield from super().search(assets)


def test_partial_source_failure_reported(db):
    REGISTRY[PartialSource.kind] = PartialSource
    try:
        setup_world(db, sources=("dw_test_partial",), channels=False)
        STATE["findings"] = [mk("high", "p1")]
        st = run_scan(db)["sources"]["dw_test_partial"]
        assert st["status"] == "partial" and st["new"] == 1 and "timed out" in st["warnings"][0]
        row = db.scalar(select(ConnectorRow).where(ConnectorRow.kind == "dw_test_partial"))
        assert row.last_status == "ok" and "1 lookup(s) failed" in row.last_error
    finally:
        REGISTRY.pop(PartialSource.kind, None)


def test_seed_creates_keyless_rows(db):
    REGISTRY.pop(FakeSource.kind)
    REGISTRY.pop(BrokenSource.kind)
    added = seed_darkweb_connectors(db)
    db.commit()
    rows = {r.kind: r for r in db.scalars(select(ConnectorRow).where(ConnectorRow.kind.in_(darkweb_kinds())))}
    assert added >= 5 and rows["ransomware_live"].enabled and not rows["github_leaks"].enabled
    assert seed_darkweb_connectors(db) == 0


@respx.mock
def test_dispatch_routing(db):
    slack = respx.post(SLACK).respond(200)
    hook = respx.post(HOOK).respond(200)
    setup_world(db, sources=())
    db.add(NotifyChannel(kind="slack", name="off", enabled=False, config={}, secret_enc=encrypt_secret(SLACK),
                         min_severity="info", events=["darkweb.finding"]))
    db.commit()
    assert notify.dispatch(db, "darkweb.finding", "high", "t", "b") == 1
    assert notify.dispatch(db, "ti.critical", "critical", "t", "b", {"path": "/iocs/5"}) == 1
    assert json.loads(hook.calls.last.request.content)["link"].endswith("/iocs/5")
    assert notify.dispatch(db, "connector.error", "critical", "t", "b") == 0
    assert notify.dispatch(db, "darkweb.finding", "low", "t", "b") == 0
    assert slack.call_count == 1 and hook.call_count == 1
    body = json.loads(slack.calls.last.request.content)
    assert "Open in Jassi" in json.dumps(body)


@respx.mock
def test_rate_limit_and_digest(db):
    slack = respx.post(SLACK).respond(200)
    setup_world(db, sources=())
    db.execute(delete(NotifyChannel).where(NotifyChannel.kind == "webhook"))
    db.commit()
    sent = sum(notify.dispatch(db, "darkweb.finding", "critical", f"t{i}", "b") for i in range(35))
    assert sent == notify.RATE_LIMIT and slack.call_count == notify.RATE_LIMIT
    ch = db.scalar(select(NotifyChannel))
    with notify._lock:
        notify._sent[ch.id].clear()
    assert notify.dispatch(db, "darkweb.finding", "critical", "after", "b") == 1
    assert "5 earlier notification(s) were suppressed" in slack.calls.last.request.content.decode()


@respx.mock
def test_dispatch_never_raises_and_hides_secret(db, caplog):
    import httpx
    respx.post(SLACK).mock(side_effect=httpx.ConnectError("boom " + SLACK))
    setup_world(db, sources=())
    assert notify.dispatch(db, "darkweb.finding", "critical", "t", "b") == 0
    assert "XXXX" not in caplog.text
    ch = db.scalar(select(NotifyChannel).where(NotifyChannel.kind == "slack"))
    ok, msg = notify.send_test(ch)
    assert not ok and "XXXX" not in msg


def test_catalog_and_formats(monkeypatch):
    kinds = {c["kind"]: c for c in notify.channel_catalog()}
    assert set(kinds) == {"slack", "teams", "webhook", "email"}
    assert kinds["email"]["secret_label"] == "SMTP password"
    m = Message("darkweb.finding", "critical", "Leak", "body", "http://jassi/darkweb")
    card = teams_payload(m)
    assert card["attachments"][0]["content"]["type"] == "AdaptiveCard"
    assert teams_payload(m, "messagecard")["@type"] == "MessageCard"
    em = build_email(m, {"from": "jassi@acme.test", "to": "a@acme.test, b@acme.test"})
    assert em["To"] == "a@acme.test, b@acme.test" and "CRITICAL" in em["Subject"]

    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            sent.update(host=host, port=port, timeout=timeout)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            sent["tls"] = True

        def login(self, u, p):
            sent["login"] = (u, p)

        def send_message(self, msg):
            sent["msg"] = msg

    import app.notify.channels as ch
    monkeypatch.setattr(ch.smtplib, "SMTP", FakeSMTP)
    row = NotifyChannel(kind="email", name="mail", config={"host": "smtp.acme.test", "port": 587, "starttls": True,
                                                            "username": "u", "from": "v@acme.test", "to": "s@acme.test"},
                        secret_enc=encrypt_secret("pw"))
    ok, msg = notify.send_test(row)
    assert ok, msg
    assert sent["tls"] and sent["login"] == ("u", "pw") and sent["timeout"] == 20
