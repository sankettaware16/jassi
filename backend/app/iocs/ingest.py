"""Bulk ingest: normalise → allowlist → in-run dedupe → batched upsert → sightings → rescore."""
from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, literal_column, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.connectors.base import CATEGORIES, Indicator
from app.iocs.allowlist import Allowlist, builtin_reason
from app.iocs.normalize import normalize
from app.iocs.scoring import rescore
from app.models import IOC, ConnectorRow, Sighting
from app.settings_store import get_all

log = logging.getLogger(__name__)

BATCH = 2000
MAX_RAW = 2048
MAX_NEW_CRITICAL = 100
_CATS = set(CATEGORIES)

_STATUS_SQL = (
    "CASE WHEN excluded.status = 'allowlisted' AND iocs.status IN ('active','expired') "
    "THEN 'allowlisted' "
    "WHEN iocs.status = 'allowlisted' AND excluded.status <> 'allowlisted' THEN 'expired' "
    "ELSE iocs.status END"
)
_CATS_SQL = "ARRAY(SELECT DISTINCT unnest(iocs.categories || excluded.categories) ORDER BY 1)"
_TAGS_SQL = "ARRAY(SELECT DISTINCT unnest(iocs.tags || excluded.tags) ORDER BY 1 LIMIT 50)"


def _ioc_upsert():
    t = IOC.__table__
    ins = insert(t)
    ex = ins.excluded
    return ins.on_conflict_do_update(
        index_elements=[t.c.type, t.c.value],
        set_={
            "first_seen": func.least(t.c.first_seen, ex.first_seen),
            "last_seen": func.greatest(t.c.last_seen, ex.last_seen),
            "categories": literal_column(_CATS_SQL),
            "tags": literal_column(_TAGS_SQL),
            "expires_at": func.greatest(t.c.expires_at, ex.expires_at),
            "status": literal_column(_STATUS_SQL),
            "status_changed_at": literal_column(
                f"CASE WHEN ({_STATUS_SQL}) <> iocs.status THEN excluded.status_changed_at "
                "ELSE iocs.status_changed_at END"
            ),
            "updated_at": literal_column(
                f"CASE WHEN ({_STATUS_SQL}) <> iocs.status "
                "OR NOT (iocs.categories @> excluded.categories) "
                "THEN excluded.updated_at ELSE iocs.updated_at END"
            ),
        },
    ).returning(t.c.id, t.c.type, t.c.value)


def _sighting_upsert():
    t = Sighting.__table__
    ins = insert(t)
    ex = ins.excluded
    return ins.on_conflict_do_update(
        index_elements=[t.c.ioc_id, t.c.connector_id],
        set_={
            "first_seen": func.least(t.c.first_seen, ex.first_seen),
            "last_seen": func.greatest(t.c.last_seen, ex.last_seen),
            "confidence": ex.confidence, "categories": ex.categories,
            "ref": func.coalesce(ex.ref, t.c.ref), "raw": func.coalesce(ex.raw, t.c.raw),
        },
    )


_BEFORE = text(
    "SELECT id, type, value, status, severity, severity_override FROM iocs "
    "WHERE type = ANY(:types) AND value = ANY(:values)"
)
_REACTIVATE = text(
    "UPDATE iocs SET status = 'active', status_changed_at = :now, "
    "updated_at = GREATEST(CAST(:now AS timestamptz), now()) "
    "WHERE id = ANY(:ids) AND status = 'expired' AND score >= :floor "
    "AND last_seen > :now - make_interval(days => COALESCE((CAST(:ttl AS jsonb) ->> type)::int, 30)) "
    "RETURNING id"
)
_EXPIRE_WEAK_NEW = text(
    "UPDATE iocs SET status = 'expired', status_changed_at = :now, "
    "updated_at = GREATEST(CAST(:now AS timestamptz), now()) "
    "WHERE id = ANY(:ids) AND status = 'active' AND score < :floor"
)
_CRITICAL = text(
    "SELECT id, type, value FROM iocs WHERE id = ANY(:ids) AND status = 'active' "
    "AND COALESCE(severity_override, severity) = 'critical'"
)
_IOC_UPSERT = _ioc_upsert()
_SIGHTING_UPSERT = _sighting_upsert()


def _aware(dt: datetime | None, now: datetime) -> datetime:
    if dt is None:
        return now
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return min(dt, now)


def _confidence(value) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError):
        return 70


def _small_raw(raw: dict | None) -> dict | None:
    if not raw:
        return None
    try:
        return raw if len(json.dumps(raw, default=str)) <= MAX_RAW else None
    except (TypeError, ValueError):
        return None


def _collect(indicators: Iterable[Indicator], now: datetime, stats: dict) -> dict:
    merged: dict[tuple[str, str], dict] = {}
    for ind in indicators:
        stats["received"] += 1
        norm = normalize(ind.type, ind.value)
        if norm is None:
            stats["invalid"] += 1
            continue
        if builtin_reason(*norm):
            stats["allowlisted"] += 1
            continue
        stats["valid"] += 1
        first = _aware(ind.first_seen, now)
        last = _aware(ind.last_seen, now)
        if first > last:
            first = last
        cats = {c for c in (ind.categories or []) if c in _CATS}
        conf = _confidence(ind.confidence)
        tags = {str(t)[:64] for t in (ind.tags or []) if t}
        cur = merged.get(norm)
        if cur is None:
            merged[norm] = {
                "first": first, "last": last, "cats": cats, "tags": tags,
                "conf": conf, "ref": ind.ref, "raw": _small_raw(ind.raw),  # bound memory on big feeds
            }
        else:
            cur["first"] = min(cur["first"], first)
            cur["last"] = max(cur["last"], last)
            cur["cats"] |= cats
            cur["tags"] |= tags
            cur["conf"] = max(cur["conf"], conf)
            cur["ref"] = cur["ref"] or ind.ref
            if cur["raw"] is None:
                cur["raw"] = _small_raw(ind.raw)
    return merged


def _upsert_batch(
    db: Session, connector_id: int, batch: list[tuple[tuple[str, str], dict]], allow: Allowlist,
    settings: dict, now: datetime, stats: dict, new_critical: list[int],
) -> None:
    keys = [k for k, _ in batch]
    wanted = set(keys)
    before = {
        (r.type, r.value): r
        for r in db.execute(_BEFORE, {"types": sorted({t for t, _ in keys}), "values": [v for _, v in keys]})
        if (r.type, r.value) in wanted
    }
    ttl = settings["ttl_days"]
    # Run-level `now` can predate this batch's transaction by minutes (long feeds, per-batch
    # commits); stamp updated_at no earlier than the transaction so output syncs don't skip it.
    stamp = max(now, db.scalar(text("SELECT now()")))
    rows = []
    for (type_, value), d in batch:
        db_allowed = allow.db_reason(type_, value) is not None
        if db_allowed:
            stats["allowlisted"] += 1
        rows.append({
            "type": type_, "value": value, "first_seen": d["first"], "last_seen": d["last"],
            "status": "allowlisted" if db_allowed else "active",
            "categories": sorted(d["cats"]), "tags": sorted(d["tags"])[:50],
            "expires_at": d["last"] + timedelta(days=int(ttl.get(type_, 30))),
            "status_changed_at": now, "updated_at": stamp,
        })
    returned = db.connection().execute(_IOC_UPSERT, rows).all()
    id_by_key = {(r.type, r.value): r.id for r in returned}
    ids = list(id_by_key.values())
    data_by_key = dict(batch)

    s_rows = []
    for key, ioc_id in id_by_key.items():
        d = data_by_key[key]
        s_rows.append({
            "ioc_id": ioc_id, "connector_id": connector_id, "first_seen": d["first"],
            "last_seen": d["last"], "confidence": d["conf"], "categories": sorted(d["cats"]),
            "ref": (d["ref"] or None) and str(d["ref"])[:1024], "raw": _small_raw(d["raw"]),
        })
    db.connection().execute(_SIGHTING_UPSERT, s_rows)

    rescore(db, ids, settings, now)

    floor = int(settings["expire_below_score"])
    existed_ids = {before[k].id for k in keys if k in before}
    new_ids = [i for i in ids if i not in existed_ids]
    res = db.execute(_REACTIVATE, {"ids": ids, "now": now, "floor": floor, "ttl": json.dumps(ttl)})
    reactivated = sum(1 for (i,) in res if i in existed_ids)
    if new_ids:
        db.execute(_EXPIRE_WEAK_NEW, {"ids": new_ids, "now": now, "floor": floor})
    stats["new"] += len(new_ids)
    stats["updated"] += len(ids) - len(new_ids)
    stats["reactivated"] += reactivated

    crit = db.execute(_CRITICAL, {"ids": ids}).all()
    for r in crit:
        prev = before.get((r.type, r.value))
        was_crit = prev is not None and prev.status == "active" and (
            (prev.severity_override or prev.severity) == "critical"
        )
        if not was_crit and len(new_critical) < MAX_NEW_CRITICAL:
            new_critical.append(r.id)


def ingest(
    db: Session, connector_row: ConnectorRow, indicators: Iterable[Indicator],
    now: datetime | None = None,
) -> dict:
    """Ingest one connector run. Commits per batch so a crash keeps progress. Returns stats:
    received, valid, invalid, allowlisted, new, updated, reactivated, unique, new_critical_ids."""
    now = now or datetime.now(timezone.utc)
    settings = get_all(db)
    allow = Allowlist.load(db, now)
    stats = {"received": 0, "valid": 0, "invalid": 0, "allowlisted": 0, "new": 0, "updated": 0,
             "reactivated": 0, "unique": 0}
    new_critical: list[int] = []
    merged = _collect(indicators, now, stats)
    stats["unique"] = len(merged)
    items = sorted(merged.items())
    for i in range(0, len(items), BATCH):
        try:
            _upsert_batch(db, connector_row.id, items[i:i + BATCH], allow, settings, now, stats, new_critical)
            db.commit()
        except Exception:
            db.rollback()
            raise
    stats["new_critical_ids"] = new_critical
    return stats
