"""Audit logging service. Sensitive values are masked before persistence."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session

from ..models import AuditLog, User
from ..utils.jsonutil import json_safe, mask_mapping


def client_ip(request: Request | None) -> str | None:
    if request is None:
        return None
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None


def log_action(
    db: Session,
    user: User | None,
    action: str,
    target_type: str = "",
    target_id: str = "",
    details: dict | None = None,
    request: Request | None = None,
    commit: bool = True,
) -> AuditLog:
    record = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else "system",
        action=action,
        target_type=target_type,
        target_id=str(target_id or ""),
        details=mask_mapping(json_safe(details or {})),
        ip_address=client_ip(request),
    )
    db.add(record)
    if commit:
        db.commit()
    return record
