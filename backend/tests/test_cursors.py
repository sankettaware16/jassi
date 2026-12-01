"""Incremental connector cursors (connectors.state): persistence, OTX/MISP use, migration."""
from datetime import datetime, timedelta, timezone

import httpx
import respx
from sqlalchemy import text

import app.connectors  # noqa: F401  (fills the registry)
import app.jobs as jobs
from app.connectors.base import REGISTRY, Connector, Indicator, make_http, register
from app.db import engine, init_db
from app.models import ConnectorRow
from tests.pipeline_fixtures import db, make_connector  # noqa: F401

CURSOR_DATA: dict = {"fail": False, "seen_state": None}


@register
class CursorFeed(Connector):
    kind = "test_cursor_feed"
    name = "Cursor feed"
    category = "feed"

    def fetch(self):
        CURSOR_DATA["seen_state"] = dict(self.state)
        self.state["n"] = int(self.state.get("n", 0)) + 1
        yield Indicator("ip", "45.8.8.8", confidence=80, categories=["c2"])
        if CURSOR_DATA["fail"]:
            raise RuntimeError("feed broke mid-run")


def test_positional_constructor_still_works():
    c = CursorFeed({}, None, make_http())
    assert c.state == {} and c.config == {}
    src = {"a": 1}
    c2 = CursorFeed({}, None, make_http(), state=src)
    c2.state["a"] = 2
    assert src == {"a": 1}  # stored as a copy


def test_state_round_trip_success_saves_failure_does_not(db):
    CURSOR_DATA["fail"] = False
    c = make_connector(db, "cur", kind="test_cursor_feed")
    assert jobs.run_connector(c.id)["status"] == "ok"
    db.expire_all()
    assert db.get(ConnectorRow, c.id).state == {"n": 1}
    assert jobs.run_connector(c.id)["status"] == "ok"
    assert CURSOR_DATA["seen_state"] == {"n": 1}
    db.expire_all()
    assert db.get(ConnectorRow, c.id).state == {"n": 2}
    CURSOR_DATA["fail"] = True
    try:
        assert jobs.run_connector(c.id)["status"] == "error"
    finally:
        CURSOR_DATA["fail"] = False
    assert CURSOR_DATA["seen_state"] == {"n": 2}
    db.expire_all()
    assert db.get(ConnectorRow, c.id).state == {"n": 2}  # failed run keeps the old cursor


def _otx_route():
    return respx.get(url__startswith="https://otx.alienvault.com/api/v1/pulses/subscribed").mock(
        return_value=httpx.Response(200, json={"results": [], "next": None}))


@respx.mock
def test_otx_uses_and_advances_cursor():
    route = _otx_route()
    c = REGISTRY["otx_pulses"]({}, "k", make_http(), state={"modified_since": "2025-03-04T05:06:07"})
    start = datetime.now(timezone.utc)
    assert list(c.fetch()) == []
    assert route.calls.last.request.url.params["modified_since"] == "2025-03-04T05:06:07"
    new = datetime.fromisoformat(c.state["modified_since"]).replace(tzinfo=timezone.utc)
    assert start - timedelta(minutes=11) <= new <= start - timedelta(minutes=9)


@respx.mock
def test_otx_without_cursor_uses_lookback_and_partial_iteration_keeps_cursor():
    route = _otx_route()
    c = REGISTRY["otx_pulses"]({"lookback_days": 3}, "k", make_http())
    list(c.fetch())
    since = datetime.fromisoformat(route.calls.last.request.url.params["modified_since"]).replace(tzinfo=timezone.utc)
    assert abs((datetime.now(timezone.utc) - since) - timedelta(days=3)) < timedelta(minutes=1)
    # A fetch that is never consumed to the end does not move the cursor.
    c2 = REGISTRY["otx_pulses"]({}, "k", make_http(), state={"modified_since": "2025-01-01T00:00:00"})
    c2.fetch()
    assert c2.state == {"modified_since": "2025-01-01T00:00:00"}


@respx.mock
def test_misp_uses_timestamp_cursor():
    import json

    route = respx.post("https://misp.example.org/attributes/restSearch").mock(
        return_value=httpx.Response(200, json={"response": {"Attribute": []}}))
    first = REGISTRY["misp"]({"url": "https://misp.example.org", "lookback_days": 2}, "k", make_http())
    list(first.fetch())
    body = json.loads(route.calls.last.request.content)
    assert body["last"] == "2d" and "timestamp" not in body
    ts = first.state["timestamp"]
    assert isinstance(ts, int) and abs(ts - (int(datetime.now(timezone.utc).timestamp()) - 600)) < 60
    second = REGISTRY["misp"]({"url": "https://misp.example.org"}, "k", make_http(), state=first.state)
    list(second.fetch())
    body = json.loads(route.calls.last.request.content)
    assert body["timestamp"] == ts and "last" not in body


def _has_state_column() -> bool:
    with engine.connect() as conn:
        return bool(conn.execute(text(
            "SELECT 1 FROM information_schema.columns WHERE table_name='connectors' AND column_name='state'"
        )).scalar())


def test_migration_adds_column_idempotently():
    init_db()
    with engine.begin() as conn:  # simulate an install from before the column existed
        conn.execute(text("ALTER TABLE connectors DROP COLUMN IF EXISTS state"))
        conn.execute(text("INSERT INTO connectors (kind, name, enabled, config, schedule_minutes, reliability, "
                          "last_status, last_count) VALUES ('test_cursor_feed', 'old', true, '{}', 60, 'C', 'never', 0)"))
    assert not _has_state_column()
    init_db()
    init_db()
    assert _has_state_column()
    with engine.begin() as conn:
        assert conn.execute(text("SELECT state FROM connectors WHERE name='old'")).scalar() == {}
        conn.execute(text("DELETE FROM connectors WHERE name='old'"))
