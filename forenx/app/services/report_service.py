"""Report generation service."""

from __future__ import annotations

from pathlib import Path

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import AnalysisRun, Investigation, Report, User
from ..utils.files import ensure_within, sha256_file
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc
from ..services import audit_service, custody_service
from ..services.analysis_service import get_current_result
from ..reports import csv_exporter, html_generator, json_exporter, pdf_generator

settings = get_settings()


def report_to_dict(report: Report) -> dict:
    return {
        "id": report.id,
        "report_id": report.report_id,
        "case_id": report.investigation.case_id if report.investigation else None,
        "format": report.format,
        "filename": report.filename,
        "size_bytes": report.size_bytes,
        "sha256": report.sha256,
        "generated_by": report.generated_by,
        "generated_at": iso_utc(report.generated_at),
        "summary": json_safe(report.summary) if report.summary else {},
    }


def generate_report(
    db: Session,
    investigation: Investigation,
    user: User,
    options: dict | None = None,
    request: Request | None = None,
) -> Report:
    options = options or {}
    fmt = str(options.get("format") or "pdf").lower()
    if fmt not in ("pdf", "html", "json", "csv"):
        raise HTTPException(status_code=422, detail="Unsupported report format")
    result = get_current_result(db, investigation)
    custody = custody_service.export_records(db, investigation)
    run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.investigation_id == investigation.id)
        .order_by(AnalysisRun.started_at.desc())
    )
    run_dict = None
    if run:
        run_dict = {
            "run_id": run.run_id,
            "status": run.status,
            "triggered_by": run.triggered_by,
            "duration_ms": round((run.finished_at - run.started_at).total_seconds() * 1000, 1) if run.finished_at else None,
            "stages": json_safe(run.stages) if run.stages else [],
        }

    count = db.query(Report).filter(Report.investigation_id == investigation.id).count()
    report_id = f"RPT-{investigation.id:04d}-{count + 1:03d}"
    filename = f"ForenX_{investigation.case_id}_{report_id}.{fmt}"
    relative = f"{investigation.case_id}/{filename}"
    path = settings.report_dir / relative
    path.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "pdf":
        pdf_generator.build_pdf(path, result, custody, generated_by=user.username, options=options, run=run_dict)
    elif fmt == "html":
        html_generator.build_html(path, result, custody, generated_by=user.username, options=options, run=run_dict)
    elif fmt == "json":
        json_exporter.build_json(path, result, custody, options=options)
    else:
        csv_exporter.build_csv(path, result, custody, options=options)

    digest = sha256_file(path)
    summary = {
        "threat_score": result["summary"].get("threat_score"),
        "threat_level": result["summary"].get("threat_level"),
        "evidence_count": result["summary"].get("evidence_count"),
        "artifact_count": result["summary"].get("artifact_count"),
        "finding_count": result["summary"].get("finding_count"),
        "timeline_events": result["summary"].get("timeline_event_count"),
        "format": fmt,
    }
    report = Report(
        report_id=report_id,
        investigation_id=investigation.id,
        format=fmt,
        filename=filename,
        storage_path=relative,
        size_bytes=path.stat().st_size,
        sha256=digest,
        generated_by=user.username,
        summary=json_safe(summary),
    )
    db.add(report)
    if investigation.status not in ("closed",):
        investigation.status = "report_generated"
    db.commit()

    custody_service.add_custody_record(
        db, investigation, user, "report_generated",
        f"Report {report_id} generated in {fmt.upper()} format (SHA-256 {digest}).",
        payload={"report_id": report_id, "format": fmt, "sha256": digest},
    )
    audit_service.log_action(
        db, user, "report.generate", "report", report_id,
        {"case_id": investigation.case_id, "format": fmt, "sha256": digest},
        request=request,
    )
    db.refresh(report)
    return report


def get_report_path(report: Report) -> Path:
    path = (settings.report_dir / report.storage_path).resolve()
    try:
        return ensure_within(settings.report_dir, path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid report storage path") from exc


def list_reports(db: Session, investigation: Investigation) -> list[dict]:
    reports = db.scalars(
        select(Report)
        .where(Report.investigation_id == investigation.id)
        .order_by(Report.generated_at.desc())
    ).all()
    return [report_to_dict(report) for report in reports]
