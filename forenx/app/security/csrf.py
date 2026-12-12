"""CSRF protection using the double-submit cookie pattern."""

from __future__ import annotations

import secrets

from fastapi import HTTPException, Request, status

from ..config import get_settings

settings = get_settings()
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def verify_csrf(request: Request) -> None:
    """Validate that the X-CSRF-Token header matches the CSRF cookie."""
    if request.method.upper() in SAFE_METHODS:
        return
    cookie_token = request.cookies.get(settings.csrf_cookie)
    header_token = request.headers.get("x-csrf-token")
    if not cookie_token or not header_token or not secrets.compare_digest(cookie_token, header_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )
