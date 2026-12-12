"""Authentication / authorization dependencies."""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import Investigation, User
from .csrf import verify_csrf
from .sessions import resolve_session

settings = get_settings()


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Session"},
    )


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(settings.session_cookie)
    session = resolve_session(db, token)
    if not session:
        raise _unauthorized()
    return session.user


def get_optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    token = request.cookies.get(settings.session_cookie)
    session = resolve_session(db, token)
    return session.user if session else None


def require_roles(*roles: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not permitted for this action",
            )
        return user

    return dependency


def require_write(user: User = Depends(get_current_user)) -> User:
    if not user.can_write:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Read-only accounts cannot modify forensic data",
        )
    return user


def get_investigation_for_user(
    case_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Investigation:
    investigation = db.query(Investigation).filter(Investigation.case_id == case_id).first()
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")
    # All authenticated laboratory users may read cases; write access is
    # enforced by ensure_can_modify on mutating endpoints.
    return investigation


def ensure_can_modify(investigation: Investigation, user: User) -> None:
    if not user.can_write:
        raise HTTPException(status_code=403, detail="Read-only accounts cannot modify this investigation")
    if user.role == "admin":
        return
    if investigation.investigator_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="Only the case owner or an administrator may modify this investigation",
        )


def ensure_not_closed(investigation: Investigation) -> None:
    if investigation.status == "closed":
        raise HTTPException(status_code=409, detail="Investigation is closed; reopen it before modifying evidence")


__all__ = [
    "get_current_user",
    "get_optional_user",
    "require_roles",
    "require_write",
    "get_investigation_for_user",
    "ensure_can_modify",
    "ensure_not_closed",
    "verify_csrf",
]
