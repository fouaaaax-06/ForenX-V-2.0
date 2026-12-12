"""Shared API helpers."""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models import Investigation


def ok(data=None, meta: dict | None = None) -> dict:
    return {"ok": True, "data": data, "meta": meta or {}}


def page_meta(total: int, page: int, page_size: int) -> dict:
    pages = max(1, (total + page_size - 1) // page_size)
    return {"total": total, "page": page, "page_size": page_size, "pages": pages}


def get_case(db: Session, case_id: str) -> Investigation:
    investigation = db.query(Investigation).filter(Investigation.case_id == case_id).first()
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return investigation


def user_to_dict(user) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() + "Z" if user.created_at else None,
        "last_login_at": user.last_login_at.isoformat() + "Z" if user.last_login_at else None,
    }


def investigation_to_dict(investigation: Investigation, include_counts: bool = True) -> dict:
    from ..utils.timeutils import iso_utc

    data = {
        "id": investigation.id,
        "case_id": investigation.case_id,
        "name": investigation.name,
        "description": investigation.description,
        "investigator_id": investigation.investigator_id,
        "investigator": investigation.investigator.full_name if investigation.investigator else None,
        "investigator_username": investigation.investigator.username if investigation.investigator else None,
        "created_at": iso_utc(investigation.created_at),
        "updated_at": iso_utc(investigation.updated_at),
        "incident_date": iso_utc(investigation.incident_date),
        "incident_type": investigation.incident_type,
        "status": investigation.status,
        "severity": investigation.severity,
        "notes": investigation.notes,
        "conclusion": investigation.conclusion,
        "archived": investigation.archived,
        "threat_score": investigation.threat_score,
        "threat_level": investigation.threat_level,
        "closed_at": iso_utc(investigation.closed_at),
    }
    if include_counts:
        data["evidence_count"] = len(investigation.evidence_sources)
        data["artifact_count"] = len(investigation.artifacts)
        data["finding_count"] = len(investigation.findings)
        data["high_risk_findings"] = sum(
            1 for finding in investigation.findings if finding.severity in ("high", "critical")
        )
        data["hypothesis_count"] = len(investigation.hypotheses)
        data["report_count"] = len(investigation.reports)
    return data
