"""ForenX application factory.

The same FastAPI application serves the JSON API (``/api``), the interactive
workspace (server-rendered shells + client-side data loading) and the API
documentation. Security headers, CSRF protection and structured error
responses are applied globally.
"""

from __future__ import annotations

import hmac
import logging
from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from starlette.exceptions import HTTPException as StarletteHTTPException

from .api import aes, analysis, auth, custody, dashboard, evidence, hypotheses, investigations, pages, reports, users
from .config import get_settings
from .database import SessionLocal, init_db
from .models import Investigation, User
from .security.csrf import SAFE_METHODS, new_csrf_token
from .seed import seed_demo_case, seed_detection_rules, seed_users

settings = get_settings()
logger = logging.getLogger("forenx")
templates = Jinja2Templates(directory=str(settings.templates_dir))

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Permitted-Cross-Domain-Policies": "none",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
}


def bootstrap() -> dict:
    """Create tables and apply idempotent seed data."""
    init_db()
    summary: dict = {"rules_created": 0, "users": [], "demo_case": None}
    with SessionLocal() as db:
        summary["rules_created"] = seed_detection_rules(db)
        user_count = db.query(User).count()
        if user_count == 0 and settings.environment != "production":
            summary["users"] = [user.username for user in seed_users(db)]
        if settings.environment != "production" and db.query(Investigation).count() == 0:
            investigation = seed_demo_case(db)
            if investigation:
                summary["demo_case"] = investigation.case_id
    return summary


@asynccontextmanager
async def lifespan(_app: FastAPI):
    summary = bootstrap()
    logger.info(
        "ForenX started: rules_created=%s users=%s demo_case=%s",
        summary["rules_created"], summary["users"], summary["demo_case"],
    )
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="ForenX — Digital Forensics & Incident Investigation Platform",
        description=(
            "Explainable multi-source forensic correlation platform. "
            "Findings are investigative aids, not proof of compromise."
        ),
        version=settings.version,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_and_csrf(request: Request, call_next):
        path = request.url.path
        csrf_cookie = request.cookies.get(settings.csrf_cookie)
        token = csrf_cookie or new_csrf_token()
        request.state.csrf_token = token

        if path.startswith("/api") and request.method.upper() not in SAFE_METHODS:
            header_token = request.headers.get("x-csrf-token")
            if not csrf_cookie or not header_token or not hmac.compare_digest(csrf_cookie, header_token):
                return JSONResponse(
                    {
                        "ok": False,
                        "error": {
                            "code": "csrf_failed",
                            "message": "Invalid or missing CSRF token. Send X-CSRF-Token matching the forenx_csrf cookie.",
                        },
                    },
                    status_code=403,
                )

        response = await call_next(request)

        if not csrf_cookie:
            already_set = any(
                settings.csrf_cookie in value
                for value in response.headers.getlist("set-cookie")
            )
            if not already_set:
                response.set_cookie(
                    settings.csrf_cookie,
                    token,
                    max_age=settings.session_ttl_hours * 3600,
                    httponly=False,
                    samesite=settings.cookie_samesite,
                    secure=settings.cookie_secure,
                    path="/",
                )
        for key, value in SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        if path.startswith("/api") or not path.startswith("/static"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.mount("/static", StaticFiles(directory=str(settings.static_dir)), name="static")

    for module in (
        auth, users, investigations, evidence, custody, analysis, aes,
        hypotheses, reports, dashboard, pages,
    ):
        app.include_router(module.router)

    def _error_page(request: Request, status_code: int, title: str, message: str) -> HTMLResponse:
        user = getattr(request.state, "user", None)
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "request": request,
                "app_name": settings.app_name,
                "tagline": settings.tagline,
                "version": settings.version,
                "current_user": user,
                "csrf_token": getattr(request.state, "csrf_token", ""),
                "active_page": "",
                "status_code": status_code,
                "error_title": title,
                "error_message": message,
            },
            status_code=status_code,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/api"):
            return JSONResponse(
                {
                    "ok": False,
                    "error": {
                        "code": exc.status_code,
                        "message": str(exc.detail),
                    },
                },
                status_code=exc.status_code,
                headers=exc.headers,
            )
        if exc.status_code == 401:
            return RedirectResponse(
                url=f"/login?next={quote(request.url.path)}", status_code=303
            )
        return _error_page(
            request,
            exc.status_code,
            "Request could not be completed",
            str(exc.detail),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        errors = [
            {
                "field": ".".join(str(part) for part in error.get("loc", []) if part != "body"),
                "message": error.get("msg", "Invalid value"),
                "type": error.get("type", ""),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            {
                "ok": False,
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed",
                    "details": errors,
                },
            },
            status_code=422,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        if request.url.path.startswith("/api"):
            return JSONResponse(
                {
                    "ok": False,
                    "error": {
                        "code": "internal_error",
                        "message": "An unexpected error occurred. The incident has been logged.",
                    },
                },
                status_code=500,
            )
        return _error_page(
            request,
            500,
            "Unexpected error",
            "An unexpected error occurred. The incident has been logged.",
        )

    @app.get("/api", include_in_schema=False)
    def api_index():
        return {
            "ok": True,
            "data": {
                "name": settings.app_name,
                "version": settings.version,
                "docs": "/api/docs",
                "openapi": "/api/openapi.json",
                "tagline": settings.tagline,
            },
            "meta": {},
        }

    return app


app = create_app()
