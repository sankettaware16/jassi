"""Runtime settings (scoring, lifecycle, retention) with strict validation."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import get_db
from app.models import User
from app.security import require_admin, require_user
from app.settings_store import DEFAULTS, get_all, set_setting

router = APIRouter(prefix="/api/settings", tags=["settings"])

INT_RANGES: dict[str, tuple[int, int]] = {
    "corroboration_per_source": (0, 50), "corroboration_max": (0, 100),
    "expire_below_score": (0, 100), "retention_days": (1, 3650), "runs_retention_days": (1, 3650),
    "darkweb_scan_hours": (1, 168),
}
DICT_RANGES: dict[str, tuple[float, float]] = {
    "severity_thresholds": (1, 100), "reliability_weights": (0.0, 1.0),
    "half_life_days": (1, 3650), "ttl_days": (1, 3650), "category_bonus": (-50, 50),
}


def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate_setting(key: str, value: Any) -> Any:
    """Return the cleaned value or raise HTTPException(422) with a readable reason."""
    if key not in DEFAULTS:
        raise HTTPException(422, f"Unknown setting '{key}'")
    default = DEFAULTS[key]
    if isinstance(default, dict):
        if not isinstance(value, dict):
            raise HTTPException(422, f"{key} must be an object")
        unknown = set(value) - set(default)
        if unknown:
            raise HTTPException(422, f"{key}: unknown keys {', '.join(sorted(unknown))}")
        lo, hi = DICT_RANGES.get(key, (float("-inf"), float("inf")))
        merged = {**default, **value}
        for k, v in merged.items():
            if not _num(v) or not lo <= v <= hi:
                raise HTTPException(422, f"{key}.{k} must be a number between {lo:g} and {hi:g}")
            if key != "reliability_weights":
                merged[k] = int(v) if float(v).is_integer() else v
        if key == "severity_thresholds":
            t = merged
            if not (t["critical"] > t["high"] > t["medium"] > t["low"] > 0):
                raise HTTPException(422, "Severity thresholds must be strictly decreasing: "
                                         "critical > high > medium > low > 0")
        return merged
    if isinstance(default, bool):
        if not isinstance(value, bool):
            raise HTTPException(422, f"{key} must be true or false")
        return value
    if isinstance(default, int):
        if not _num(value) or not float(value).is_integer():
            raise HTTPException(422, f"{key} must be a whole number")
        lo, hi = INT_RANGES.get(key, (0, 10**9))
        if not lo <= value <= hi:
            raise HTTPException(422, f"{key} must be between {lo} and {hi}")
        return int(value)
    if isinstance(default, float):
        if not _num(value):
            raise HTTPException(422, f"{key} must be a number")
        return float(value)
    if isinstance(default, str):
        if not isinstance(value, str) or len(value) > 10000:
            raise HTTPException(422, f"{key} must be text (max 10000 characters)")
        return value
    return value


@router.get("")
def read_settings(db: Session = Depends(get_db), _: User = Depends(require_user)) -> dict:
    return get_all(db)


@router.put("")
def write_settings(body: dict[str, Any], db: Session = Depends(get_db), user: User = Depends(require_admin)) -> dict:
    if not body:
        raise HTTPException(422, "No settings given")
    cleaned = {k: validate_setting(k, v) for k, v in body.items()}
    current = get_all(db)
    changed = {k: v for k, v in cleaned.items() if current.get(k) != v}
    for k, v in changed.items():
        set_setting(db, k, v)
    if changed:
        audit(db, user.username, "settings.update", None, changed)
        db.commit()
    return get_all(db)
