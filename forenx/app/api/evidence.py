"""Evidence management API."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import get_db
from ..models import EvidenceSource, Investigation, User
from ..schemas import EvidenceAcknowledgeRequest, EvidenceUpdate, EvidenceVerifyRequest
from ..security.deps import (
    ensure_can_modify,
    ensure_not_closed,
    get_current_user,
    get_investigation_for_user,
    require_write,
)
from ..services import audit_service, custody_service, evidence_service
from ..services.evidence_service import evidence_to_dict, preview_evidence
from ..utils.files import ensure_within
from ..utils.timeutils import parse_timestamp
from .common import ok

router = APIRouter(prefix="/api", tags=["Evidence"])
settings = get_settings()


def _get_evidence(db: Session, evidence_id: str) -> EvidenceSource:
    evidence = db.scalar(select(EvidenceSource).where(EvidenceSource.evidence_id == evidence_id))
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return evidence


def _evidence_path(evidence: EvidenceSource) -> Path:
    path = (settings.evidence_dir / evidence.storage_path).resolve()
    try:
        return ensure_within(settings.evidence_dir, path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid evidence storage path") from exc


@router.get("/investigations/{case_id}/evidence")
def list_evidence(
    source_category: str | None = None,
    hash_status: str | None = None,
    analysis_state: str | None = None,
    search: str | None = None,
    investigation: Investigation = Depends(get_investigation_for_user),
):
    items = sorted(investigation.evidence_sources, key=lambda item: item.import_timestamp)
    if source_category:
        items = [item for item in items if item.source_category == source_category]
    if hash_status:
        items = [item for item in items if item.hash_status == hash_status]
    if analysis_state:
        items = [item for item in items if item.analysis_state == analysis_state]
    if search:
        needle = search.lower()
        items = [
            item for item in items
            if needle in item.original_filename.lower()
            or needle in item.evidence_id.lower()
            or needle in (item.description or "").lower()
        ]
    return ok([evidence_to_dict(item) for item in items], {"total": len(items)})


@router.post("/investigations/{case_id}/evidence")
def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    source_category: str = Form("generic_json"),
    description: str = Form(""),
    evidence_owner: str = Form(""),
    acquisition_timestamp: str | None = Form(None),
    reference_sha256: str | None = Form(None),
    synthetic: bool = Form(False),
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(require_write),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    if acquisition_timestamp:
        parsed, _, _, _ = parse_timestamp(acquisition_timestamp)
        if parsed is None:
            raise HTTPException(status_code=422, detail="acquisition_timestamp is not a valid timestamp")
    record = evidence_service.import_evidence(
        db, investigation, user, file,
        source_category=source_category,
        description=description,
        evidence_owner=evidence_owner or user.full_name or user.username,
        acquisition_timestamp=acquisition_timestamp,
        reference_sha256=reference_sha256,
        synthetic=synthetic,
        request=request,
    )
    return ok(evidence_to_dict(record))


@router.get("/evidence/{evidence_id}")
def get_evidence(
    evidence_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    return ok(evidence_to_dict(evidence, include_custody=True))


@router.patch("/evidence/{evidence_id}")
def update_evidence(
    evidence_id: str,
    payload: EvidenceUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    ensure_can_modify(evidence.investigation, user)
    ensure_not_closed(evidence.investigation)
    changes = payload.model_dump(exclude_unset=True)
    if "acquisition_timestamp" in changes and changes["acquisition_timestamp"]:
        parsed, _, _, _ = parse_timestamp(changes["acquisition_timestamp"])
        if parsed is None:
            raise HTTPException(status_code=422, detail="acquisition_timestamp is not a valid timestamp")
        evidence.acquisition_timestamp = parsed
    for field in ("source_category", "evidence_owner", "description"):
        if field in changes and changes[field] is not None:
            setattr(evidence, field, changes[field])
    db.commit()
    custody_service.add_custody_record(
        db, evidence.investigation, user, "evidence_metadata_updated",
        f"Evidence metadata updated: {', '.join(sorted(changes)) or 'no changes'}.",
        evidence=evidence,
        payload={"fields": sorted(changes)},
    )
    audit_service.log_action(
        db, user, "evidence.update", "evidence", evidence.evidence_id,
        {"fields": sorted(changes)}, request=request,
    )
    return ok(evidence_to_dict(evidence))


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(
    evidence_id: str,
    payload: EvidenceVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    ensure_can_modify(evidence.investigation, user)
    result = evidence_service.verify_evidence(
        db, evidence, user, payload.reference_sha256, request=request
    )
    return ok(result)


@router.post("/evidence/{evidence_id}/acknowledge")
def acknowledge_mismatch(
    evidence_id: str,
    payload: EvidenceAcknowledgeRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    ensure_can_modify(evidence.investigation, user)
    ensure_not_closed(evidence.investigation)
    evidence_service.acknowledge_mismatch(db, evidence, user, payload.note, request=request)
    return ok(evidence_to_dict(evidence))


@router.post("/evidence/{evidence_id}/archive")
def archive_evidence(
    evidence_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    ensure_can_modify(evidence.investigation, user)
    evidence_service.archive_evidence(db, evidence, user, request=request)
    return ok(evidence_to_dict(evidence))


@router.get("/evidence/{evidence_id}/preview")
def preview(
    evidence_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    result = preview_evidence(evidence)
    custody_service.add_custody_record(
        db, evidence.investigation, user, "evidence_accessed",
        "Evidence preview opened in the investigator interface (read-only).",
        evidence=evidence,
    )
    audit_service.log_action(
        db, user, "evidence.preview", "evidence", evidence.evidence_id, request=request,
    )
    return ok(result)


@router.get("/evidence/{evidence_id}/download")
def download_evidence(
    evidence_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    path = _evidence_path(evidence)
    if not path.exists():
        raise HTTPException(status_code=410, detail="Stored evidence file is missing from the vault")
    custody_service.add_custody_record(
        db, evidence.investigation, user, "evidence_exported",
        f"Original evidence exported as {evidence.original_filename} (read-only).",
        evidence=evidence,
        payload={"filename": evidence.original_filename, "sha256": evidence.sha256},
    )
    audit_service.log_action(
        db, user, "evidence.download", "evidence", evidence.evidence_id,
        {"filename": evidence.original_filename}, request=request,
    )
    return FileResponse(
        path,
        filename=evidence.original_filename,
        media_type="application/octet-stream",
    )


@router.get("/evidence/{evidence_id}/custody")
def evidence_custody(
    evidence_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    evidence = _get_evidence(db, evidence_id)
    records = sorted(evidence.custody_records, key=lambda item: item.seq)
    return ok([custody_service.record_to_dict(record) for record in records])
