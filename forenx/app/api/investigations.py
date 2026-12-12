"""Investigation management API."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import AnalysisRun, Investigation, ThreatScore, User
from ..schemas import InvestigationCreate, InvestigationStatusUpdate, InvestigationUpdate
from ..security.deps import (
    ensure_can_modify,
    ensure_not_closed,
    get_current_user,
    get_investigation_for_user,
    require_write,
)
from ..services import audit_service, custody_service
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc, utcnow
from .common import investigation_to_dict, ok, page_meta

router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


def _next_case_id(db: Session) -> str:
    year = utcnow().year
    prefix = f"CASE-{year}-"
    count = db.query(Investigation).filter(Investigation.case_id.like(f"{prefix}%")).count()
    while True:
        candidate = f"{prefix}{count + 1:04d}"
        if not db.scalar(select(Investigation).where(Investigation.case_id == candidate)):
            return candidate
        count += 1


@router.get("")
def list_investigations(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=200),
    status: str | None = None,
    severity: str | None = None,
    archived: bool | None = False,
    search: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    query = select(Investigation)
    if archived is not None:
        query = query.where(Investigation.archived == archived)
    if status:
        query = query.where(Investigation.status == status)
    if severity:
        query = query.where(Investigation.severity == severity)
    if search:
        like = f"%{search}%"
        query = query.where(or_(
            Investigation.name.ilike(like),
            Investigation.case_id.ilike(like),
            Investigation.description.ilike(like),
        ))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(Investigation.updated_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return ok([investigation_to_dict(item) for item in rows], page_meta(total, page, page_size))


@router.post("")
def create_investigation(
    payload: InvestigationCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
):
    investigation = Investigation(
        case_id=_next_case_id(db),
        name=payload.name,
        description=payload.description,
        investigator_id=user.id,
        incident_date=payload.incident_date,
        incident_type=payload.incident_type,
        severity=payload.severity,
        notes=payload.notes,
        status="created",
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)
    custody_service.add_custody_record(
        db, investigation, user, "case_created",
        f"Investigation {investigation.case_id} created.",
        payload={"name": investigation.name, "severity": investigation.severity},
    )
    audit_service.log_action(
        db, user, "investigation.create", "investigation", investigation.case_id,
        {"name": investigation.name}, request=request,
    )
    return ok(investigation_to_dict(investigation))


@router.get("/{case_id}")
def get_investigation(
    investigation: Investigation = Depends(get_investigation_for_user),
):
    return ok(investigation_to_dict(investigation))


@router.patch("/{case_id}")
def update_investigation(
    payload: InvestigationUpdate,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(investigation, field, value)
    investigation.updated_at = utcnow()
    db.commit()
    custody_service.add_custody_record(
        db, investigation, user, "case_updated",
        f"Case metadata updated: {', '.join(sorted(changes)) or 'no changes'}.",
        payload={"fields": sorted(changes)},
    )
    audit_service.log_action(
        db, user, "investigation.update", "investigation", investigation.case_id,
        {"fields": sorted(changes)}, request=request,
    )
    return ok(investigation_to_dict(investigation))


@router.post("/{case_id}/status")
def update_status(
    payload: InvestigationStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    ensure_can_modify(investigation, user)
    previous = investigation.status
    investigation.status = payload.status
    if payload.status == "closed":
        investigation.closed_at = utcnow()
    elif previous == "closed":
        investigation.closed_at = None
    investigation.updated_at = utcnow()
    db.commit()
    custody_service.add_custody_record(
        db, investigation, user, "status_changed",
        f"Case status changed from {previous} to {payload.status}. {payload.note}".strip(),
        payload={"from": previous, "to": payload.status, "note": payload.note},
    )
    audit_service.log_action(
        db, user, "investigation.status", "investigation", investigation.case_id,
        {"from": previous, "to": payload.status}, request=request,
    )
    return ok(investigation_to_dict(investigation))


@router.post("/{case_id}/archive")
def archive_investigation(
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    ensure_can_modify(investigation, user)
    investigation.archived = True
    investigation.updated_at = utcnow()
    db.commit()
    custody_service.add_custody_record(
        db, investigation, user, "case_archived", "Investigation archived (evidence retained).",
    )
    audit_service.log_action(
        db, user, "investigation.archive", "investigation", investigation.case_id, request=request,
    )
    return ok(investigation_to_dict(investigation))


@router.get("/{case_id}/overview")
def investigation_overview(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
):
    artifacts = investigation.artifacts
    findings = investigation.findings
    evidence = investigation.evidence_sources
    latest_run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.investigation_id == investigation.id)
        .order_by(AnalysisRun.started_at.desc())
    )
    latest_threat = db.scalar(
        select(ThreatScore)
        .where(ThreatScore.investigation_id == investigation.id)
        .order_by(ThreatScore.computed_at.desc())
    )
    return ok({
        "investigation": investigation_to_dict(investigation),
        "stats": {
            "evidence_count": len(evidence),
            "verified_evidence": sum(1 for item in evidence if item.hash_status == "verified"),
            "unverified_evidence": sum(1 for item in evidence if item.hash_status in ("unverified", "mismatch")),
            "artifact_count": len(artifacts),
            "suspicious_artifacts": sum(1 for item in artifacts if item.is_suspicious),
            "relationship_count": len(investigation.relationships),
            "finding_count": len(findings),
            "high_risk_findings": sum(1 for item in findings if item.severity in ("high", "critical")),
            "timeline_events": len(investigation.timeline_events),
            "hypothesis_count": len(investigation.hypotheses),
            "report_count": len(investigation.reports),
        },
        "artifacts_by_type": dict(Counter(item.artifact_type for item in artifacts)),
        "findings_by_severity": dict(Counter(item.severity for item in findings)),
        "evidence_by_category": dict(Counter(item.source_category for item in evidence)),
        "latest_run": {
            "run_id": latest_run.run_id,
            "status": latest_run.status,
            "started_at": iso_utc(latest_run.started_at),
            "finished_at": iso_utc(latest_run.finished_at),
            "stats": json_safe(latest_run.stats) if latest_run.stats else {},
            "stages": json_safe(latest_run.stages) if latest_run.stages else [],
            "error": latest_run.error,
        } if latest_run else None,
        "latest_threat": {
            "score": latest_threat.score,
            "level": latest_threat.level,
            "confidence": latest_threat.confidence,
            "computed_at": iso_utc(latest_threat.computed_at),
        } if latest_threat else None,
        "recent_timeline": [
            {
                "id": event.id,
                "event_time": iso_utc(event.event_time),
                "title": event.title,
                "severity": event.severity,
                "source_category": event.source_category,
            }
            for event in sorted(
                investigation.timeline_events,
                key=lambda item: item.event_time or utcnow(),
                reverse=True,
            )[:10]
        ],
        "integrity": {
            "valid": all(item.hash_status != "mismatch" for item in evidence),
            "mismatches": [item.evidence_id for item in evidence if item.hash_status == "mismatch"],
        },
    })


@router.get("/{case_id}/activity")
def investigation_activity(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
):
    custody = custody_service.export_records(db, investigation)
    runs = db.scalars(
        select(AnalysisRun)
        .where(AnalysisRun.investigation_id == investigation.id)
        .order_by(AnalysisRun.started_at.desc())
        .limit(10)
    ).all()
    return ok({
        "custody": custody[-30:],
        "runs": [
            {
                "run_id": run.run_id,
                "status": run.status,
                "started_at": iso_utc(run.started_at),
                "finished_at": iso_utc(run.finished_at),
                "triggered_by": run.triggered_by,
                "stats": json_safe(run.stats) if run.stats else {},
                "error": run.error,
            }
            for run in runs
        ],
    })
