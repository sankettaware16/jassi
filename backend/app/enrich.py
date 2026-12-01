"""On-demand enrichment: fan out to enabled enrichment connectors with a 24 h cache, plus local Jassi knowledge."""
from __future__ import annotations

import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.connectors.base import REGISTRY, ConnectorError, make_http
from app.models import IOC, ConnectorRow, EnrichmentCache, Sighting
from app.security import decrypt_secret

log = logging.getLogger(__name__)
CACHE_TTL = timedelta(hours=24)
ENRICH_TIMEOUT = 20.0


def _normalize(ioc_type: str, value: str) -> tuple[str, str]:
    try:
        from app.iocs.normalize import normalize
    except ImportError:
        normalize = None
    if normalize is not None:
        res = normalize(ioc_type, value)
        if res is None:
            raise ValueError(f"invalid {ioc_type}: {value!r}")
        return res
    value = value.strip()
    if ioc_type in ("ip", "cidr"):
        value = str(ipaddress.ip_network(value, strict=False) if ioc_type == "cidr" else ipaddress.ip_address(value))
    elif ioc_type == "domain":
        value = value.lower().rstrip(".")
    return ioc_type, value


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def jassi_summary(db: Session, ioc_type: str, value: str) -> dict:
    """What Jassi itself knows: the matching IOC row and, for IPs, active CIDRs containing it."""
    ioc = db.execute(select(IOC).where(IOC.type == ioc_type, IOC.value == value)).scalar_one_or_none()
    out: dict = {"found": ioc is not None}
    if ioc is not None:
        sources = sorted(db.execute(select(ConnectorRow.name).join(Sighting, Sighting.connector_id == ConnectorRow.id)
                                    .where(Sighting.ioc_id == ioc.id)).scalars())
        out.update(id=ioc.id, score=ioc.score, severity=ioc.effective_severity, status=ioc.status,
                   source_count=ioc.source_count, sources=sources, categories=list(ioc.categories or []),
                   first_seen=_iso(ioc.first_seen), last_seen=_iso(ioc.last_seen),
                   expires_at=_iso(ioc.expires_at), note=ioc.note)
    if ioc_type == "ip":
        try:
            with db.begin_nested():
                rows = db.execute(text(
                    "SELECT id, value, score, severity, status FROM iocs WHERE type = 'cidr' "
                    "AND status = 'active' AND value::cidr >>= CAST(:ip AS inet) ORDER BY score DESC LIMIT 5"
                ), {"ip": value}).mappings().all()
            out["within_cidrs"] = [dict(r) for r in rows]
        except SQLAlchemyError:
            out["within_cidrs"] = []
    return out


def _call(cls, config: dict, secret: str | None, ioc_type: str, value: str) -> tuple[bool, dict | str]:
    http = make_http(timeout=ENRICH_TIMEOUT)
    try:
        return True, cls(config, secret, http).enrich(ioc_type, value)
    except ConnectorError as e:
        return False, str(e)
    except Exception as e:  # a provider bug must not break the whole lookup
        log.exception("enrichment %s failed", cls.kind)
        return False, f"{type(e).__name__}: {e}"
    finally:
        http.close()


def enrich(db: Session, ioc_type: str, value: str, refresh: bool = False) -> dict:
    """{provider_kind: {name, ok, data|error, cached, fetched_at}, 'jassi': {...}} for one indicator."""
    ioc_type, value = _normalize(ioc_type, value)
    now = datetime.now(timezone.utc)
    results: dict = {}
    todo: list[tuple[ConnectorRow, type]] = []
    rows = db.execute(select(ConnectorRow).where(ConnectorRow.enabled.is_(True)).order_by(ConnectorRow.id)).scalars()
    for row in rows:
        cls = REGISTRY.get(row.kind)
        if cls is None or cls.category != "enrichment" or ioc_type not in cls.ioc_types:
            continue
        if not refresh:
            hit = db.get(EnrichmentCache, (row.kind, ioc_type, value))
            if hit is not None and now - hit.fetched_at < CACHE_TTL:
                results[row.kind] = {"name": row.name, "ok": True, "data": hit.data, "cached": True,
                                     "fetched_at": _iso(hit.fetched_at)}
                continue
        todo.append((row, cls))

    if todo:
        with ThreadPoolExecutor(max_workers=min(8, len(todo))) as pool:
            futures = [(row, pool.submit(_call, cls, dict(row.config or {}), decrypt_secret(row.secret_enc),
                                         ioc_type, value)) for row, cls in todo]
            for row, fut in futures:
                ok, payload = fut.result()
                entry: dict = {"name": row.name, "ok": ok, "cached": False, "fetched_at": _iso(now)}
                if ok:
                    entry["data"] = payload
                    db.execute(insert(EnrichmentCache).values(
                        provider=row.kind, type=ioc_type, value=value, data=payload, fetched_at=now
                    ).on_conflict_do_update(
                        index_elements=["provider", "type", "value"], set_={"data": payload, "fetched_at": now}))
                else:
                    entry["error"] = payload
                results[row.kind] = entry
        db.commit()

    results["jassi"] = jassi_summary(db, ioc_type, value)
    return results
