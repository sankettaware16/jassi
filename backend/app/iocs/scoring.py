"""Explainable noisy-OR corroboration scoring (ARCHITECTURE "Scoring")."""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import BigInteger, any_, literal, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from app.models import IOC, ConnectorRow, Sighting
from app.settings_store import get_all

CHUNK = 5000
_BULK_UPDATE = text(
    "UPDATE iocs SET score = v.score, severity = v.severity, source_count = v.source_count, "
    "categories = v.categories, score_breakdown = v.score_breakdown, "
    # never older than this transaction: a sync watermark taken meanwhile must not skip the row
    "updated_at = GREATEST(CAST(:now AS timestamptz), now()) "
    "FROM jsonb_to_recordset(CAST(:data AS jsonb)) AS v(id bigint, score int, severity text, "
    "source_count int, categories varchar[], score_breakdown jsonb) WHERE iocs.id = v.id"
)


def severity_for(score: int, thresholds: dict) -> str:
    for sev in ("critical", "high", "medium", "low"):
        if score >= thresholds.get(sev, 101):
            return sev
    return "info"


def score_ioc(
    ioc_type: str, sightings: list[dict], settings: dict, now: datetime | None = None
) -> tuple[int, str, dict]:
    """Score one indicator from its sightings.

    Each sighting: {reliability: 'A'..'E', confidence: 0-100, last_seen: datetime,
    categories: list[str], connector: str}. Returns (score, severity, breakdown)."""
    now = now or datetime.now(timezone.utc)
    weights = settings["reliability_weights"]
    half_life = max(0.01, float(settings["half_life_days"].get(ioc_type, 14)))
    bonus_map = settings["category_bonus"]
    sources = []
    miss = 1.0
    categories: set[str] = set()
    connectors: set[str] = set()
    for s in sightings:
        w = float(weights.get(s.get("reliability") or "C", 0.6))
        c = max(0, min(100, int(s.get("confidence") if s.get("confidence") is not None else 70))) / 100
        last = s.get("last_seen") or now
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        age = max(0.0, (now - last).total_seconds() / 86400)
        r = 0.5 ** (age / half_life)
        p = w * c * r
        miss *= 1 - p
        categories.update(s.get("categories") or [])
        connectors.add(str(s.get("connector")))
        sources.append({
            "connector": s.get("connector"), "weight": round(w, 3), "confidence": round(c, 3),
            "recency": round(r, 3), "evidence": round(p, 3),
        })
    base = 100 * (1 - miss)
    distinct = len(connectors)
    corroboration = min(
        int(settings["corroboration_max"]),
        int(settings["corroboration_per_source"]) * max(0, distinct - 1),
    )
    category = max((int(bonus_map.get(c, 0)) for c in categories), default=0)
    score = int(max(0, min(100, round(base + corroboration + category))))
    if not sightings:
        score = 0
    severity = severity_for(score, settings["severity_thresholds"])
    sources.sort(key=lambda x: x["evidence"], reverse=True)
    breakdown = {
        "sources": sources, "base": round(base, 1), "corroboration": corroboration,
        "category": category, "score": score, "severity": severity,
    }
    return score, severity, breakdown


def _rescore_chunk(db: Session, ids: list[int], settings: dict, now: datetime) -> int:
    rows = db.execute(
        select(
            Sighting.ioc_id, Sighting.confidence, Sighting.last_seen, Sighting.categories,
            ConnectorRow.name, ConnectorRow.reliability, ConnectorRow.id,
        ).join(ConnectorRow, ConnectorRow.id == Sighting.connector_id)
        .where(Sighting.ioc_id == any_(literal(ids, ARRAY(BigInteger))))
    ).all()
    by_ioc: dict[int, list[dict]] = defaultdict(list)
    for ioc_id, conf, last, cats, cname, rel, cid in rows:
        by_ioc[ioc_id].append({
            "reliability": rel, "confidence": conf, "last_seen": last,
            "categories": cats or [], "connector": cname or f"connector-{cid}",
        })
    current = db.execute(
        select(IOC.id, IOC.type, IOC.score, IOC.severity, IOC.source_count, IOC.categories)
        .where(IOC.id == any_(literal(ids, ARRAY(BigInteger))))
    ).all()
    changes = []
    for ioc_id, type_, score0, sev0, count0, cats0 in current:
        sights = by_ioc.get(ioc_id, [])
        score, sev, breakdown = score_ioc(type_, sights, settings, now)
        cats = sorted({c for s in sights for c in s["categories"]})
        count = len({s["connector"] for s in sights})
        if (score, sev, count, cats) != (score0, sev0, count0, sorted(cats0 or [])):
            changes.append({
                "id": ioc_id, "score": score, "severity": sev, "source_count": count,
                "categories": cats, "score_breakdown": breakdown,
            })
    if changes:
        db.execute(_BULK_UPDATE, {"data": json.dumps(changes), "now": now})
    return len(changes)


def rescore(
    db: Session, ioc_ids: list[int] | None = None, settings: dict | None = None,
    now: datetime | None = None,
) -> int:
    """Recompute score/severity for the given IOCs (None = all active ones). Only rows whose
    score, severity, source_count or categories changed are written (and get updated_at bumped).
    Does not commit. Returns the number of changed rows."""
    settings = settings or get_all(db)
    now = now or datetime.now(timezone.utc)
    changed = 0
    if ioc_ids is not None:
        ids = sorted(set(ioc_ids))
        for i in range(0, len(ids), CHUNK):
            changed += _rescore_chunk(db, ids[i:i + CHUNK], settings, now)
        return changed
    last_id = 0
    while True:
        ids = list(db.scalars(
            select(IOC.id).where(IOC.status == "active", IOC.id > last_id).order_by(IOC.id).limit(CHUNK)
        ))
        if not ids:
            break
        changed += _rescore_chunk(db, ids, settings, now)
        last_id = ids[-1]
    return changed
