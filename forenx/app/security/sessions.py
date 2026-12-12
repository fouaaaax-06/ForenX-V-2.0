"""Server-side session management with signed opaque tokens.

Only a SHA-256 hash of the session token is persisted, so a database leak does
not expose usable sessions. Cookies are HttpOnly + SameSite=Lax (Secure when
configured for HTTPS).
"""

from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import User, UserSession
from ..utils.jsonutil import sha256_text
from ..utils.timeutils import utcnow

settings = get_settings()


def _client_ip(request: Request | None) -> str | None:
    if request is None:
        return None
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host[:64] if request.client else None


def create_session(db: Session, user: User, request: Request | None = None) -> tuple[str, UserSession]:
    raw_token = secrets.token_urlsafe(48)
    csrf_token = secrets.token_urlsafe(32)
    record = UserSession(
        session_id=secrets.token_hex(16),
        token_hash=sha256_text(raw_token),
        user_id=user.id,
        csrf_token=csrf_token,
        expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
        ip_address=_client_ip(request),
        user_agent=(request.headers.get("user-agent", "")[:300] if request else None),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return raw_token, record


def resolve_session(db: Session, raw_token: str | None) -> UserSession | None:
    if not raw_token:
        return None
    record = db.scalar(select(UserSession).where(UserSession.token_hash == sha256_text(raw_token)))
    if not record or record.revoked:
        return None
    if record.expires_at <= utcnow():
        record.revoked = True
        db.commit()
        return None
    if not record.user or not record.user.is_active:
        return None
    return record


def revoke_session(db: Session, raw_token: str | None) -> None:
    if not raw_token:
        return
    record = db.scalar(select(UserSession).where(UserSession.token_hash == sha256_text(raw_token)))
    if record:
        record.revoked = True
        db.commit()


def revoke_all_for_user(db: Session, user_id: int) -> None:
    records = db.scalars(select(UserSession).where(UserSession.user_id == user_id)).all()
    for record in records:
        record.revoked = True
    db.commit()


def set_session_cookies(response, raw_token: str, csrf_token: str) -> None:
    max_age = settings.session_ttl_hours * 3600
    response.set_cookie(
        settings.session_cookie,
        raw_token,
        max_age=max_age,
        httponly=True,
        samesite=settings.cookie_samesite,
        secure=settings.cookie_secure,
        path="/",
    )
    # Double-submit CSRF cookie must be readable by the same-origin frontend.
    response.set_cookie(
        settings.csrf_cookie,
        csrf_token,
        max_age=max_age,
        httponly=False,
        samesite=settings.cookie_samesite,
        secure=settings.cookie_secure,
        path="/",
    )


def clear_session_cookies(response) -> None:
    response.delete_cookie(settings.session_cookie, path="/")
    response.delete_cookie(settings.csrf_cookie, path="/")
