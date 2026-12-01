"""Append-only audit trail."""
from sqlalchemy.orm import Session

from app.models import AuditLog


def audit(db: Session, actor: str, action: str, target: str | None = None, detail: dict | None = None) -> None:
    db.add(AuditLog(actor=actor, action=action, target=target, detail=detail or {}))
