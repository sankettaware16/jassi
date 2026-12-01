"""Engine, sessions, Base, schema creation."""
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_config


class Base(DeclarativeBase):
    pass


engine = create_engine(get_config().database_url, pool_pre_ping=True, pool_size=10, max_overflow=20)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db() -> None:
    """Create all tables (idempotent). Serialised with an advisory lock: app and worker start together."""
    from app import models  # noqa: F401  (register models)

    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(4242001)"))
        Base.metadata.create_all(conn)
        # Additive migrations for existing installs (create_all never alters existing tables).
        conn.execute(text("ALTER TABLE connectors ADD COLUMN IF NOT EXISTS state JSONB NOT NULL DEFAULT '{}'::jsonb"))
