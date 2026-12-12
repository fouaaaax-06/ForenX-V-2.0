"""Server-rendered application pages.

The pages are thin shells: all forensic data is loaded from the documented
REST API by the frontend JavaScript, so the same API powers both the UI and
external integrations.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import Investigation, User
from ..security.deps import get_optional_user, require_roles
from ..services import dashboard_service
from .common import investigation_to_dict

router = APIRouter(include_in_schema=False)
settings = get_settings()

templates = Jinja2Templates(directory=str(settings.templates_dir))


def _base_context(request: Request, user: User | None) -> dict:
    return {
        "request": request,
        "app_name": settings.app_name,
        "tagline": settings.tagline,
        "version": settings.version,
        "current_user": user,
        "csrf_token": getattr(request.state, "csrf_token", ""),
        "active_page": "",
        "environment": settings.environment,
    }


def _render(
    request: Request,
    template: str,
    user: User | None,
    status_code: int = 200,
    **context,
) -> HTMLResponse:
    payload = _base_context(request, user)
    payload.update(context)
    return templates.TemplateResponse(request, template, payload, status_code=status_code)


def _redirect_login(request: Request) -> RedirectResponse:
    target = request.url.path
    if request.url.query:
        target += "?" + request.url.query
    return RedirectResponse(url=f"/login?next={target}", status_code=303)


@router.get("/", response_class=HTMLResponse)
def index(request: Request, user: User | None = Depends(get_optional_user)):
    if not user:
        return _redirect_login(request)
    return RedirectResponse(url="/dashboard", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=303)
    return _render(request, "login.html", None, next_url=request.query_params.get("next", "/dashboard"))


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    overview = dashboard_service.dashboard_overview(db, user)
    return _render(
        request, "dashboard.html", user,
        active_page="dashboard",
        overview=overview,
    )


@router.get("/investigations", response_class=HTMLResponse)
def investigations_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    return _render(request, "investigations.html", user, active_page="investigations")


@router.get("/investigations/{case_id}", response_class=HTMLResponse)
def workspace_page(
    case_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    investigation = db.scalar(select(Investigation).where(Investigation.case_id == case_id))
    if not investigation:
        return _render(
            request, "error.html", user,
            status_code=404,
            error_title="Investigation not found",
            error_message=f"No investigation with case ID {case_id} exists.",
            active_page="investigations",
        )
    return _render(
        request, "workspace.html", user,
        active_page="investigations",
        investigation=investigation_to_dict(investigation),
        can_write=user.can_write and (user.is_admin or investigation.investigator_id == user.id),
    )


@router.get("/profile", response_class=HTMLResponse)
def profile_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    return _render(request, "profile.html", user, active_page="profile")


@router.get("/admin/users", response_class=HTMLResponse)
def admin_users_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    if not user.is_admin:
        return _render(
            request, "error.html", user,
            status_code=403,
            error_title="Access denied",
            error_message="Administrator privileges are required to manage users.",
            active_page="admin",
        )
    return _render(request, "admin_users.html", user, active_page="admin")


@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    if not user.is_admin:
        return _render(
            request, "error.html", user,
            status_code=403,
            error_title="Access denied",
            error_message="Administrator privileges are required to read the audit trail.",
            active_page="admin",
        )
    return _render(request, "admin_audit.html", user, active_page="admin")


@router.get("/admin/rules", response_class=HTMLResponse)
def admin_rules_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
):
    if not user:
        return _redirect_login(request)
    if not user.is_admin:
        return _render(
            request, "error.html", user,
            status_code=403,
            error_title="Access denied",
            error_message="Administrator privileges are required to configure detection rules.",
            active_page="admin",
        )
    return _render(request, "admin_rules.html", user, active_page="admin")
