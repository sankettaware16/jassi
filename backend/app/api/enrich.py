"""On-demand enrichment of one indicator across the configured enrichment providers."""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.common import IOC_TYPES
from app.db import get_db
from app.models import User
from app.security import require_user

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/enrich", tags=["enrich"])


@router.get("/{ioc_type}/{value:path}")
def enrich_indicator(ioc_type: str, value: str, refresh: bool = False, db: Session = Depends(get_db),
                     _: User = Depends(require_user)) -> dict:
    if ioc_type not in IOC_TYPES:
        raise HTTPException(422, f"type must be one of {', '.join(IOC_TYPES)}")
    try:
        from app.iocs.normalize import normalize
        norm = normalize(ioc_type, value)
        if not norm:
            raise HTTPException(422, f"'{value}' is not a valid {ioc_type}")
        ioc_type, value = norm
    except ImportError:
        pass
    try:
        from app.enrich import enrich
    except ImportError:
        raise HTTPException(503, "Enrichment module is not available")
    result = enrich(db, ioc_type, value, refresh)
    db.commit()
    return result if isinstance(result, dict) else {"type": ioc_type, "value": value, "results": result}
