"""DarkWatch scan: run every enabled dark-web source over the enabled assets, upsert findings, notify."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

import app.connectors  # noqa: F401  (fill the registry)
from app.config import get_config
from app.connectors.base import REGISTRY, Finding, make_http
from app.darkweb.matching import SEVERITY_RANK
from app.models import ConnectorRow, DwAsset, DwFinding
from app.notify import dispatch
from app.security import decrypt_secret

log = logging.getLogger(__name__)
MAX_INDIVIDUAL_ALERTS = 10
MAX_FINDINGS_PER_SOURCE = 2000


def darkweb_kinds() -> list[str]:
    return [k for k, c in REGISTRY.items() if c.category == "darkweb"]


def seed_darkweb_connectors(db: Session) -> int:
    """Create rows for the dark-web sources when none exist (keyless ones enabled). Returns rows added."""
    kinds = darkweb_kinds()
    if not kinds or db.scalar(select(func.count()).select_from(ConnectorRow).where(ConnectorRow.kind.in_(kinds))):
        return 0
    added = 0
    for kind in sorted(kinds):
        cls = REGISTRY[kind]
        if cls.requires_key:
            continue
        db.add(ConnectorRow(
            kind=kind, name=cls.name, enabled=not cls.key_optional, config={},
            schedule_minutes=cls.default_schedule_minutes, reliability=cls.default_reliability,
            last_status="never", last_count=0,
        ))
        added += 1
    db.flush()
    return added


def _material(data: dict | None, title: str, url: str | None, severity: str) -> str:
    data = data or {}
    return str(data["_material"]) if "_material" in data else f"{title}|{url}|{severity}"


def upsert_finding(db: Session, f: Finding, asset_ids: dict[str, int], now: datetime) -> tuple[DwFinding, str]:
    """Insert or refresh one finding by fingerprint. Returns (row, 'new'|'reopened'|'seen').

    Analyst status is kept (acknowledged / false_positive stay put); a resolved finding whose
    material data changed is reopened as 'new' so it alerts again.
    """
    row = db.scalar(select(DwFinding).where(DwFinding.fingerprint == f.fingerprint))
    asset_id = asset_ids.get(f.asset_value.strip().lower())
    if row is None:
        row = DwFinding(
            asset_id=asset_id, source=f.source, title=f.title[:2000], url=f.url, severity=f.severity,
            fingerprint=f.fingerprint, data=f.data or {}, status="new", first_seen=now, last_seen=now,
        )
        db.add(row)
        db.flush()
        return row, "new"
    changed = _material(row.data, row.title, row.url, row.severity) != _material(f.data, f.title, f.url, f.severity)
    row.last_seen = now
    row.title, row.url, row.severity, row.data = f.title[:2000], f.url, f.severity, f.data or {}
    if asset_id and not row.asset_id:
        row.asset_id = asset_id
    if row.status == "resolved" and changed:
        row.status, row.notified_at = "new", None
        return row, "reopened"
    return row, "seen"


def _notify(db: Session, source: str, rows: list[DwFinding], asset_values: dict[int, str]) -> int:
    if not rows:
        return 0
    rows = sorted(rows, key=lambda r: -SEVERITY_RANK.get(r.severity, 0))
    now = datetime.now(timezone.utc)
    sent = 0
    for r in rows[:MAX_INDIVIDUAL_ALERTS]:
        asset = asset_values.get(r.asset_id or 0)
        body = (f"Source: {source}\nAsset: {asset or 'n/a'}\n"
                f"Severity: {r.severity}\n" + (f"Reference: {r.url}\n" if r.url else ""))
        n = dispatch(db, "darkweb.finding", r.severity, r.title, body,
                     {"finding_id": r.id, "source": source, "url": r.url, "asset_id": r.asset_id,
                      "asset": asset, "severity": r.severity, "path": f"/darkweb?finding={r.id}"})
        if n:
            r.notified_at = now
            sent += n
    rest = rows[MAX_INDIVIDUAL_ALERTS:]
    if rest:
        top = rest[0].severity
        lines = "\n".join(f"- [{r.severity}] {r.title}" for r in rest[:25])
        n = dispatch(db, "darkweb.finding", top, f"DarkWatch: {len(rest)} more new findings from {source}",
                     lines + ("\n..." if len(rest) > 25 else ""), {"source": source, "path": "/darkweb"})
        if n:
            for r in rest:
                r.notified_at = now
            sent += n
    return sent


def run_scan(db: Session) -> dict:
    """Scan all enabled dark-web sources. One failing source never stops the others. Returns stats per source."""
    seed_darkweb_connectors(db)
    db.commit()
    assets_rows = db.scalars(select(DwAsset).where(DwAsset.enabled.is_(True)).order_by(DwAsset.id)).all()
    assets = [{"id": a.id, "kind": a.kind, "value": a.value} for a in assets_rows]
    asset_ids = {a.value.strip().lower(): a.id for a in assets_rows}
    asset_values = {a.id: a.value for a in assets_rows}
    kinds = darkweb_kinds()
    rows = db.scalars(select(ConnectorRow).where(ConnectorRow.enabled.is_(True),
                                                 ConnectorRow.kind.in_(kinds)).order_by(ConnectorRow.id)).all()
    stats: dict = {"assets": len(assets), "sources": {}}
    if not assets:
        return stats
    for row in rows:
        st = {"findings": 0, "new": 0, "reopened": 0, "notified": 0, "status": "ok", "error": None,
              "warnings": []}
        stats["sources"][row.kind if row.kind not in stats["sources"] else f"{row.kind}#{row.id}"] = st
        now = datetime.now(timezone.utc)
        row.last_run_at, row.last_status = now, "running"
        db.commit()
        to_notify: list[DwFinding] = []
        conn = None
        try:
            with make_http(get_config().http_timeout) as http:
                conn = REGISTRY[row.kind](row.config or {}, decrypt_secret(row.secret_enc), http)
                seen: set[str] = set()
                for f in conn.search(assets):
                    if f.fingerprint in seen:
                        continue
                    seen.add(f.fingerprint)
                    if f.asset_value.strip().lower() not in asset_ids:
                        log.warning("darkweb %s yielded finding for unknown asset", row.kind)
                        continue
                    r, state = upsert_finding(db, f, asset_ids, now)
                    st["findings"] += 1
                    if state != "seen":
                        st[state] += 1
                        to_notify.append(r)
                    if st["findings"] >= MAX_FINDINGS_PER_SOURCE:
                        break
            db.commit()
            row.last_status, row.last_error, row.last_success_at = "ok", None, datetime.now(timezone.utc)
            row.last_count = st["findings"]
            if conn is not None and conn.warnings:
                # partial failure (e.g. crt.sh timeout for one asset): scan went on, operator sees why
                st["status"], st["warnings"] = "partial", conn.warnings[:10]
                row.last_error = f"{len(conn.warnings)} lookup(s) failed: {conn.warnings[0]}"[:1000]
        except Exception as e:
            log.exception("darkweb source %s failed", row.kind)
            try:
                db.commit()  # keep findings yielded before the failure
            except Exception:
                db.rollback()
                to_notify = []
            row = db.get(ConnectorRow, row.id)
            row.last_status, row.last_error = "error", str(e)[:1000]
            row.last_count = st["findings"]
            st["status"], st["error"] = "error", str(e)[:300]
            st["warnings"] = conn.warnings[:10] if conn is not None else []
        db.commit()
        if to_notify:
            st["notified"] = _notify(db, row.kind, to_notify, asset_values)
            db.commit()
    return stats
