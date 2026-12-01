"""Delivery job: push IOC changes since the last sync to one output (upserts + deletes)."""
from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import BigInteger, and_, any_, bindparam, or_, select, text, tuple_
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from app.connectors.base import ConnectorError, make_http
from app.models import IOC, ConnectorRow, OutputRow, Sighting
from app.outputs.base import OUTPUT_REGISTRY, SEVERITY_ORDER, ioc_doc
from app.security import decrypt_secret

log = logging.getLogger(__name__)
BATCH = 5000
STATE_KEY = "_state"
MARKER_KEY = "_full_marker"  # jassi.sync_marker of the last full resync (orphan cleanup)
RETRY_KEY = "_retry_ids"  # IOC ids the output rejected; re-sent by the next incremental sync
RETRY_CAP = 50000

_COLS = (IOC.id, IOC.type, IOC.value, IOC.first_seen, IOC.last_seen, IOC.updated_at, IOC.score,
         IOC.severity, IOC.severity_override, IOC.status, IOC.source_count, IOC.categories,
         IOC.tags, IOC.expires_at)


@dataclass
class IocView:
    id: int
    type: str
    value: str
    first_seen: datetime
    last_seen: datetime
    updated_at: datetime | None
    score: int
    severity: str
    severity_override: str | None
    status: str
    source_count: int
    categories: list[str]
    tags: list[str]
    expires_at: datetime | None

    @property
    def effective_severity(self) -> str:
        return self.severity_override or self.severity


def severities_at_least(min_severity: str) -> list[str]:
    floor = SEVERITY_ORDER.get(min_severity, 0)
    return [s for s, o in SEVERITY_ORDER.items() if o >= floor]


def severity_filter(min_severity: str):
    """SQL condition: effective severity >= min_severity, written so (status, severity) index applies."""
    sevs = severities_at_least(min_severity)
    return or_(and_(IOC.severity_override.is_(None), IOC.severity.in_(sevs)),
               IOC.severity_override.in_(sevs))


def _qualifying(min_severity: str):
    return and_(IOC.status == "active", severity_filter(min_severity))


def _cap_key():
    return tuple_(IOC.score, -IOC.id)


def compute_cutoff(db: Session, min_severity: str, max_indicators: int) -> tuple[int, int] | None:
    """(score, -id) of the N-th best qualifying IOC; None when uncapped or fewer than N qualify."""
    if max_indicators <= 0:
        return None
    row = db.execute(
        select(IOC.score, IOC.id).where(_qualifying(min_severity))
        .order_by(IOC.score.desc(), IOC.id.asc()).offset(max_indicators - 1).limit(1)
    ).first()
    return (row.score, -row.id) if row else None


def _watermark(db: Session) -> datetime:
    """Sync start time, pulled back to the oldest open transaction (max 15 min) so late commits are not missed."""
    row = db.execute(text(
        "SELECT LEAST(clock_timestamp(), GREATEST(clock_timestamp() - interval '15 minutes', "
        "COALESCE((SELECT min(xact_start) FROM pg_stat_activity WHERE datname = current_database() "
        "AND pid <> pg_backend_pid() AND xact_start IS NOT NULL AND state <> 'idle'), clock_timestamp())))"
    )).scalar_one()
    return row


def _sources(db: Session, ids: list[int]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = defaultdict(list)
    rows = db.execute(select(Sighting.ioc_id, ConnectorRow.name)
                      .join(ConnectorRow, ConnectorRow.id == Sighting.connector_id)
                      .where(Sighting.ioc_id.in_(ids)))
    for ioc_id, name in rows:
        out[ioc_id].append(name)
    return {k: sorted(set(v)) for k, v in out.items()}


def _stream(db: Session, where) -> Iterator[list[IocView]]:
    last_id = 0
    while True:
        rows = db.execute(select(*_COLS).where(where, IOC.id > last_id).order_by(IOC.id).limit(BATCH)).all()
        if not rows:
            return
        yield [IocView(*r) for r in rows]
        last_id = rows[-1].id


def _max_indicators(row: OutputRow) -> int:
    try:
        return max(0, int((row.config or {}).get("max_indicators") or 0))
    except (TypeError, ValueError):
        return 0


def sync_output(db: Session, output_row: OutputRow, full: bool = False) -> dict:
    """Deliver changes to one output and update its status columns. Never raises for delivery errors.

    Returns {ok, full, upserts, deletes, indexed, deleted, errors, error?} (+ orphans_deleted on a
    full resync of an output that supports orphan cleanup).
    """
    cls = OUTPUT_REGISTRY.get(output_row.kind)
    stats: dict = {"ok": False, "full": full, "upserts": 0, "deletes": 0, "indexed": 0, "deleted": 0,
                   "errors": 0, "error_samples": []}
    if cls is None:
        return _finish(db, output_row, stats, f"Unknown output kind '{output_row.kind}'")
    min_sev = output_row.min_severity or "medium"
    cap = _max_indicators(output_row)
    state = dict((output_row.config or {}).get(STATE_KEY) or {})
    if output_row.last_sync_at is None or state.get("min_severity") != min_sev or state.get("max_indicators") != cap:
        full = True  # first sync or delivery rules changed: re-evaluate everything
    stats["full"] = full

    started_at = _watermark(db)
    cutoff = compute_cutoff(db, min_sev, cap)
    prev_cutoff = tuple(state["cutoff"]) if state.get("cutoff") else None
    since = output_row.last_sync_at

    def qualifies(v: IocView) -> bool:
        if v.status != "active" or SEVERITY_ORDER.get(v.effective_severity, 0) < SEVERITY_ORDER.get(min_sev, 0):
            return False
        return cutoff is None or (v.score, -v.id) >= cutoff

    cfg = output_row.config or {}
    retry_ids = [int(i) for i in (cfg.get(RETRY_KEY) or [])][:RETRY_CAP]
    failed_ids: list[int] = []
    http = make_http()
    output = cls(cfg, decrypt_secret(output_row.secret_enc), http)
    orphan_capable = callable(getattr(output, "remove_orphans", None))
    marker = cfg.get(MARKER_KEY)
    if orphan_capable:
        if full:
            marker = datetime.now(timezone.utc).isoformat()
        output.sync_marker = marker
    try:
        if full:
            output.setup()
            streams = [IOC.id > 0]
        else:
            streams = [IOC.updated_at > since]
            if cutoff != prev_cutoff:
                # The top-N boundary moved: IOCs between old and new cutoff changed membership
                # without their own updated_at changing.
                lo = min((c for c in (cutoff, prev_cutoff) if c is not None), default=None)
                hi = max((c for c in (cutoff, prev_cutoff) if c is not None), default=None)
                band = [_qualifying(min_sev), IOC.updated_at <= since]
                band.append(_cap_key() <= tuple_(*hi))
                if None not in (cutoff, prev_cutoff):
                    band.append(_cap_key() >= tuple_(*lo))
                streams.append(and_(*band))
            if retry_ids:  # rejected last time: re-send even though updated_at did not change
                streams.append(and_(IOC.updated_at <= since,
                                    IOC.id == any_(bindparam("retry_ids", retry_ids, type_=ARRAY(BigInteger)))))
        for where in streams:
            for batch in _stream(db, where):
                srcs = _sources(db, [v.id for v in batch])
                ups, dels = [], []
                for v in batch:
                    (ups if qualifies(v) else dels).append(ioc_doc(v, srcs.get(v.id, [])))
                res = output.push(ups, dels) or {}
                stats["upserts"] += len(ups)
                stats["deletes"] += len(dels)
                for k in ("indexed", "deleted", "errors"):
                    stats[k] += int(res.get(k, 0) or 0)
                stats["error_samples"] = (stats["error_samples"] + list(res.get("error_samples") or []))[:5]
                failed_ids.extend(int(i) for i in (res.get("failed_ids") or []))
        if full and orphan_capable and not stats["errors"]:
            # Every delivered doc now carries `marker`; anything else is an orphan (purged / never qualifies).
            try:
                stats["orphans_deleted"] = output.remove_orphans(marker)
            except ConnectorError as e:  # upserts landed: keep the watermark, report the cleanup failure
                stats["errors"] += 1
                stats["error_samples"] = (stats["error_samples"] + [f"orphan cleanup: {e}"])[:5]
    except Exception as e:  # delivery failure: keep the watermark so the next run retries
        db.rollback()
        log.warning("output %s sync failed: %s", output_row.id, e)
        return _finish(db, output_row, stats, str(e) or type(e).__name__)
    finally:
        close = getattr(output, "close", None)
        if callable(close):
            close()
        http.close()

    output_row.last_sync_at = started_at
    new_cfg = {**(output_row.config or {}), STATE_KEY: {
        "min_severity": min_sev, "max_indicators": cap, "cutoff": list(cutoff) if cutoff else None}}
    if orphan_capable and marker:
        new_cfg[MARKER_KEY] = marker
    new_cfg.pop(RETRY_KEY, None)
    if failed_ids:
        new_cfg[RETRY_KEY] = sorted(set(failed_ids))[:RETRY_CAP]
    output_row.config = new_cfg  # new dict so SQLAlchemy sees the JSONB change
    err = None
    if stats["errors"]:
        err = f"{stats['errors']} document(s) rejected: " + "; ".join(stats["error_samples"][:3])
    stats["ok"] = err is None
    return _finish(db, output_row, stats, err)


def _finish(db: Session, row: OutputRow, stats: dict, error: str | None) -> dict:
    row.last_status = "error" if error else "ok"
    row.last_error = error[:2000] if error else None
    row.last_count = stats["upserts"] + stats["deletes"]
    if error:
        stats["ok"] = False
        stats["error"] = error
    db.commit()
    return stats
