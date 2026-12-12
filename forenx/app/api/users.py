"""User administration and audit log API (admin only)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import AuditLog, User
from ..schemas import AdminPasswordReset, UserCreate, UserUpdate
from ..security.deps import get_current_user, require_roles
from ..security.passwords import hash_password, validate_password_strength
from ..security.sessions import revoke_all_for_user
from ..services import audit_service
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc
from .common import ok, page_meta, user_to_dict

router = APIRouter(prefix="/api", tags=["Administration"])


@router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    users = db.scalars(select(User).order_by(User.username.asc())).all()
    return ok([user_to_dict(user) for user in users], {"total": len(users)})


@router.post("/users")
def create_user(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    existing = db.scalar(select(User).where(func.lower(User.username) == payload.username.lower()))
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")
    if payload.email:
        email_exists = db.scalar(select(User).where(func.lower(User.email) == payload.email.lower()))
        if email_exists:
            raise HTTPException(status_code=409, detail="Email already exists")
    problems = validate_password_strength(payload.password)
    if problems:
        raise HTTPException(status_code=422, detail="; ".join(problems))
    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    audit_service.log_action(
        db, admin, "user.create", "user", user.username,
        {"role": user.role}, request=request,
    )
    return ok(user_to_dict(user))


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id and payload.is_active is False:
        raise HTTPException(status_code=409, detail="You cannot deactivate your own account")
    if payload.email is not None:
        user.email = payload.email
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.role is not None:
        if user.id == admin.id and payload.role != "admin":
            raise HTTPException(status_code=409, detail="You cannot remove your own administrator role")
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
        if not payload.is_active:
            revoke_all_for_user(db, user.id)
    db.commit()
    audit_service.log_action(
        db, admin, "user.update", "user", user.username,
        payload.model_dump(exclude_none=True), request=request,
    )
    return ok(user_to_dict(user))


@router.post("/users/{user_id}/reset-password")
def reset_password(
    user_id: int,
    payload: AdminPasswordReset,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    problems = validate_password_strength(payload.new_password)
    if problems:
        raise HTTPException(status_code=422, detail="; ".join(problems))
    user.password_hash = hash_password(payload.new_password)
    db.commit()
    revoke_all_for_user(db, user.id)
    audit_service.log_action(db, admin, "user.password_reset", "user", user.username, request=request)
    return ok({"message": "Password reset; all sessions revoked"})


@router.get("/audit")
def audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    action: str | None = None,
    username: str | None = None,
    target_type: str | None = None,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    query = select(AuditLog)
    if action:
        query = query.where(AuditLog.action.ilike(f"%{action}%"))
    if username:
        query = query.where(AuditLog.username.ilike(f"%{username}%"))
    if target_type:
        query = query.where(AuditLog.target_type == target_type)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(AuditLog.timestamp.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return ok(
        [
            {
                "id": row.id,
                "username": row.username,
                "action": row.action,
                "target_type": row.target_type,
                "target_id": row.target_id,
                "details": json_safe(row.details) if row.details else {},
                "ip_address": row.ip_address,
                "timestamp": iso_utc(row.timestamp),
            }
            for row in rows
        ],
        page_meta(total, page, page_size),
    )
