"""Runtime settings stored in the DB, with defaults."""
import copy

from sqlalchemy.orm import Session

from app.models import Setting

DEFAULTS: dict = {
    "severity_thresholds": {"critical": 85, "high": 70, "medium": 45, "low": 20},
    "reliability_weights": {"A": 0.90, "B": 0.75, "C": 0.60, "D": 0.45, "E": 0.30},
    "half_life_days": {"ip": 7, "cidr": 30, "url": 14, "domain": 30},
    "ttl_days": {"ip": 14, "cidr": 60, "url": 30, "domain": 45},
    "category_bonus": {
        "c2": 15, "botnet": 15, "ransomware": 15, "malware": 10, "exploit": 10, "phishing": 8,
        "compromised": 5, "bruteforce": 5, "scanner": 0, "suspicious": 0, "proxy": -5,
        "anonymizer": -10, "spam": -5,
    },
    "corroboration_per_source": 4,
    "corroboration_max": 12,
    "expire_below_score": 10,
    "retention_days": 90,
    "runs_retention_days": 30,
    "org_allowlist_note": "",
    "darkweb_scan_hours": 6,
}


def get_setting(db: Session, key: str):
    row = db.get(Setting, key)
    if row is not None:
        return row.value
    return copy.deepcopy(DEFAULTS.get(key))


def get_all(db: Session) -> dict:
    out = copy.deepcopy(DEFAULTS)
    for row in db.query(Setting).all():
        out[row.key] = row.value
    return out


def set_setting(db: Session, key: str, value) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
