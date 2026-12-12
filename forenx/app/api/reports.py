"""Report generation, listing and download API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Investigation, Report, User
from ..schemas import ReportGenerateRequest
from ..security.deps import (
    ensure_can_modify,
    ensure_not_closed,
    get_current_user,
    get_investigation_for_user,
    require_write,
)
from ..services import report_service
from ..services.report_service import get_report_path, report_to_dict
from .common import ok

router = APIRouter(prefix="/api", tags=["Reports"])

MEDIA_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html",
    "json": "application/json",
    "csv": "text/csv",
}


@router.post("/investigations/{case_id}/reports")
def generate_report(
    payload: ReportGenerateRequest,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(require_write),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    report = report_service.generate_report(
        db,
        investigation,
        user,
        options=payload.model_dump(),
        request=request,
    )
    return ok(report_to_dict(report))


@router.get("/investigations/{case_id}/reports")
def list_reports(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    reports = report_service.list_reports(db, investigation)
    return ok(reports, {"total": len(reports)})


@router.get("/reports/{report_id}")
def get_report(
    report_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    report = db.scalar(select(Report).where(Report.report_id == report_id))
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return ok(report_to_dict(report))


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    report = db.scalar(select(Report).where(Report.report_id == report_id))
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    path = get_report_path(report)
    if not path.exists():
        raise HTTPException(status_code=410, detail="Report file is missing from the report store")
    return FileResponse(
        path,
        filename=report.filename,
        media_type=MEDIA_TYPES.get(report.format, "application/octet-stream"),
    )
