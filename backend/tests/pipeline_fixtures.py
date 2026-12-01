"""Shared fixtures for tests/test_pipeline_*.py (own Postgres database, fake feed connector)."""
import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://jassi:jassi@localhost:55433/jassi_pipeline")

import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.connectors.base import Connector, Indicator, register  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import ConnectorRow  # noqa: E402

FAKE_DATA: dict[str, list] = {"items": [], "error": None}


@register
class FakeFeed(Connector):
    kind = "test_fake_feed"
    name = "Fake feed"
    category = "feed"
    ioc_types = ["ip", "domain", "url"]
    default_schedule_minutes = 60
    default_reliability = "B"

    def fetch(self):
        if FAKE_DATA["error"]:
            raise RuntimeError(FAKE_DATA["error"])
        yield from FAKE_DATA["items"]


@register
class FakeEnrich(Connector):
    kind = "test_fake_enrich"
    name = "Fake enrichment"
    category = "enrichment"


_inited = False


@pytest.fixture()
def db():
    global _inited
    if not _inited:
        init_db()
        _inited = True
    s = SessionLocal()
    s.execute(text(
        "TRUNCATE iocs, sightings, connectors, allowlist, runs, settings, outputs RESTART IDENTITY CASCADE"
    ))
    s.commit()
    FAKE_DATA["items"], FAKE_DATA["error"] = [], None
    yield s
    s.rollback()
    s.close()


def make_connector(db, name="feed-a", reliability="B", kind="test_fake_feed", **kw) -> ConnectorRow:
    row = ConnectorRow(kind=kind, name=name, reliability=reliability, enabled=True, config={}, **kw)
    db.add(row)
    db.commit()
    return row


__all__ = ["db", "make_connector", "FAKE_DATA", "Indicator"]
