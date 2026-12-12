"""Dashboard, health and analyzer-adapter status API."""

from __future__ import annotations

import os
import shutil
import sysconfig
from importlib.util import find_spec
from pathlib import Path

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import User
from ..security.deps import get_current_user
from ..services import dashboard_service
from ..utils.timeutils import iso_utc, utcnow
from .common import ok

router = APIRouter(prefix="/api", tags=["Dashboard"])
settings = get_settings()


@router.get("/dashboard")
def dashboard(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    return ok(dashboard_service.dashboard_overview(db, user))


@router.get("/health")
def health(db: Session = Depends(get_db)):
    database_ok = True
    database_error = None
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - defensive
        database_ok = False
        database_error = type(exc).__name__
    return ok({
        "status": "ok" if database_ok else "degraded",
        "app": settings.app_name,
        "version": settings.version,
        "environment": settings.environment,
        "database": {"ok": database_ok, "error": database_error},
        "server_time": iso_utc(utcnow()),
        "external_tools_executed": False,
    })


def _module_status(module: str) -> dict:
    available = find_spec(module) is not None
    return {"available": available, "mode": "native" if available else "unavailable"}


def _binary_status(binary: str) -> dict:
    path = shutil.which(binary)
    if binary == "vol" and not path:
        scripts = Path(sysconfig.get_path("scripts"))
        executable = scripts / ("vol.exe" if os.name == "nt" else "vol")
        path = str(executable) if executable.is_file() else None
    return {
        "available": bool(path),
        "path": path,
        "mode": "offline-analysis" if binary == "vol" and path else "import-only",
        "executed_by_forenx": False,
    }


@router.get("/adapters")
def adapters(user: User = Depends(get_current_user)):
    """Report adapter availability without running tools during this status check.

    Explicit pipeline runs may execute fixed Volatility plugins for Windows
    memory evidence. Disk images still require prepared Autopsy/TSK output.
    """
    volatility = _binary_status("vol")
    return ok({
        "native_parsers": [
            {"name": "Canonical ForenX JSON", "status": "available", "category": "generic_json"},
            {"name": "Autopsy / The Sleuth Kit export (CSV/JSON)", "status": "import-only", "category": "disk"},
            {
                "name": "Volatility 3 Windows memory analysis (pslist/netscan, offline)",
                "status": "available" if volatility["available"] else "unavailable",
                "category": "memory",
            },
            {"name": "Browser history export (CSV/JSON)", "status": "available", "category": "browser"},
            {"name": "Wi-Fi profile export (JSON)", "status": "available", "category": "wifi"},
            {"name": "Router configuration diff (JSON)", "status": "available", "category": "router"},
            {"name": "Firewall log export (CSV/JSON)", "status": "available", "category": "firewall"},
            {"name": "AES laboratory reference (JSON)", "status": "available", "category": "aes"},
        ],
        "external_tools": [
            _binary_status("autopsy"),
            volatility,
            _binary_status("volatility3"),
            _binary_status("tshark"),
            _binary_status("mmls"),
        ],
        "python_modules": {
            "pandas": _module_status("pandas"),
            "networkx": _module_status("networkx"),
            "cryptography": _module_status("cryptography"),
            "reportlab": _module_status("reportlab"),
        },
        "policy": {
            "executes_uploaded_files": False,
            "connects_to_artifact_endpoints": False,
            "recovers_real_credentials": False,
            "aes_validation": "laboratory reference data only",
            "raw_memory_analysis": "offline Volatility 3 Windows pslist/netscan; requires cached symbols",
            "raw_disk_analysis": "not performed; import prepared Autopsy/Sleuth Kit output",
        },
    })
