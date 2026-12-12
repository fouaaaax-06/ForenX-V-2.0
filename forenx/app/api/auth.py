"""Authentication API."""

from __future__ import annotations

import time
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import User
from ..schemas import AdminPasswordReset, LoginRequest, PasswordChangeRequest, UserUpdate
from ..security.deps import get_current_user
from ..security.passwords import hash_password, validate_password_strength, verify_password
from ..security.csrf import new_csrf_token
from ..security.sessions import (
    clear_session_cookies,
    create_session,
    revoke_all_for_user,
    revoke_session,
    set_session_cookies,
)
from ..services import audit_service
from ..utils.timeutils import utcnow
from .common import ok, user_to_dict

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
settings = get_settings()

_attempts: dict[str, list[float]] = defaultdict(list)
_WINDOW = 300.0
_MAX_ATTEMPTS = 15


@router.get("/csrf")
def csrf_token():
    """Issue a double-submit CSRF token for API-only clients."""
    token = new_csrf_token()
    response = JSONResponse(ok({"csrf_token": token}))
    response.set_cookie(
        settings.csrf_cookie,
        token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=False,
        samesite=settings.cookie_samesite,
        secure=settings.cookie_secure,
        path="/",
    )
    return response


def _rate_limit(key: str) -> None:
    now = time.monotonic()
    attempts = [stamp for stamp in _attempts[key] if now - stamp < _WINDOW]
    if len(attempts) >= _MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")
    attempts.append(now)
    _attempts[key] = attempts


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = audit_service.client_ip(request) or "unknown"
    _rate_limit(f"{ip}:{payload.username.lower()}")
    user = db.scalar(select(User).where(func.lower(User.username) == payload.username.lower()))
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        audit_service.log_action(
            db, user, "auth.login_failed", "user", payload.username,
            {"reason": "invalid_credentials"}, request=request,
        )
        raise HTTPException(status_code=401, detail="Invalid username or password")

    _attempts.pop(f"{ip}:{payload.username.lower()}", None)
    user.last_login_at = utcnow()
    db.commit()
    raw_token, session = create_session(db, user, request)
    audit_service.log_action(
        db, user, "auth.login", "user", user.username,
        {"session_id": session.session_id}, request=request,
    )
    response = JSONResponse(ok({
        "user": user_to_dict(user),
        "csrf_token": session.csrf_token,
        "permissions": {"can_write": user.can_write, "is_admin": user.is_admin},
    }))
    set_session_cookies(response, raw_token, session.csrf_token)
    return response


@router.post("/logout")
def logout(request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    token = request.cookies.get(settings.session_cookie)
    revoke_session(db, token)
    audit_service.log_action(db, user, "auth.logout", "user", user.username, request=request)
    response = JSONResponse(ok({"message": "Signed out"}))
    clear_session_cookies(response)
    return response


@router.get("/me")
def me(request: Request, user: User = Depends(get_current_user)):
    return ok({
        "user": user_to_dict(user),
        "csrf_token": request.cookies.get(settings.csrf_cookie),
        "permissions": {"can_write": user.can_write, "is_admin": user.is_admin},
    })


@router.patch("/profile")
def update_profile(
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if payload.role is not None or payload.is_active is not None:
        raise HTTPException(status_code=403, detail="Only an administrator can change role or account status")
    if payload.email is not None:
        user.email = payload.email
    if payload.full_name is not None:
        user.full_name = payload.full_name
    db.commit()
    audit_service.log_action(db, user, "profile.update", "user", user.username, request=request)
    return ok(user_to_dict(user))


@router.post("/change-password")
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    problems = validate_password_strength(payload.new_password)
    if problems:
        raise HTTPException(status_code=422, detail="; ".join(problems))
    if verify_password(payload.new_password, user.password_hash):
        raise HTTPException(status_code=422, detail="New password must differ from the current password")
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    revoke_all_for_user(db, user.id)
    raw_token, session = create_session(db, user, request)
    audit_service.log_action(db, user, "auth.password_changed", "user", user.username, request=request)
    response = JSONResponse(ok({"message": "Password changed; other sessions revoked"}))
    set_session_cookies(response, raw_token, session.csrf_token)
    return response
