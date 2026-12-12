"""AES laboratory validation API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analyzers.aes.validator import validate_candidate
from ..database import get_db
from ..models import AESValidation, DetectionFinding, EvidenceSource, Investigation, User
from ..schemas import AESValidateRequest
from ..security.deps import (
    ensure_can_modify,
    ensure_not_closed,
    get_current_user,
    get_investigation_for_user,
    require_write,
)
from ..services import audit_service, custody_service
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc
from .common import ok

router = APIRouter(prefix="/api", tags=["AES Laboratory Validation"])


def _validation_to_dict(record: AESValidation) -> dict:
    return {
        "id": record.id,
        "validation_id": record.validation_id,
        "candidate_id": record.candidate_id,
        "algorithm": record.algorithm,
        "mode": record.mode,
        "key_length": record.key_length,
        "padding": record.padding,
        "iv_present": record.iv_present,
        "validation_result": record.validation_result,
        "confidence": record.confidence,
        "masked_key": record.masked_key,
        "key_fingerprint": record.key_fingerprint,
        "parameters": json_safe(record.parameters) if record.parameters else {},
        "notes": record.notes,
        "evidence_id": record.evidence_source.evidence_id if record.evidence_source else None,
        "created_at": iso_utc(record.created_at),
        "known_plaintext_length": len(record.known_plaintext or ""),
        "known_ciphertext_length": len(record.known_ciphertext or ""),
    }


@router.post("/investigations/{case_id}/aes/validate")
def validate_aes(
    payload: AESValidateRequest,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(require_write),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)

    evidence = None
    if payload.evidence_id:
        evidence = db.scalar(select(EvidenceSource).where(
            EvidenceSource.evidence_id == payload.evidence_id,
            EvidenceSource.investigation_id == investigation.id,
        ))
        if not evidence:
            raise HTTPException(status_code=404, detail="Evidence not found in this investigation")

    result = validate_candidate(
        key_value=payload.key,
        key_encoding=payload.key_encoding,
        mode=payload.mode,
        iv_value=payload.iv,
        iv_encoding=payload.iv_encoding,
        padding=payload.padding,
        plaintext=payload.plaintext,
        plaintext_encoding=payload.plaintext_encoding,
        ciphertext=payload.ciphertext,
        ciphertext_encoding=payload.ciphertext_encoding,
    )

    count = db.query(AESValidation).filter(AESValidation.investigation_id == investigation.id).count()
    record = AESValidation(
        validation_id=f"AES-{investigation.id:04d}-{count + 1:04d}",
        investigation_id=investigation.id,
        evidence_source_id=evidence.id if evidence else None,
        candidate_id=payload.candidate_id,
        algorithm="AES",
        mode=payload.mode,
        key_length=int(result.get("key_length") or 0),
        padding=payload.padding,
        iv_present=bool(payload.iv),
        known_plaintext=(payload.plaintext or "")[:20000],
        known_ciphertext=(payload.ciphertext or "")[:40000],
        validation_result=str(result.get("result") or "error"),
        confidence=1.0 if result.get("valid") else 0.2,
        parameters=json_safe(result),
        masked_key=str(result.get("masked_key") or ""),
        key_fingerprint=str(result.get("key_fingerprint") or ""),
        notes=payload.notes,
    )
    db.add(record)
    db.flush()

    if result.get("valid"):
        existing = db.scalar(select(DetectionFinding).where(
            DetectionFinding.investigation_id == investigation.id,
            DetectionFinding.rule_key == "FX-R010",
            DetectionFinding.finding_id == f"FND-{investigation.id:04d}-A{record.id:04d}",
        ))
        if not existing:
            db.add(DetectionFinding(
                finding_id=f"FND-{investigation.id:04d}-A{record.id:04d}",
                investigation_id=investigation.id,
                rule_key="FX-R010",
                rule_name="AES laboratory candidate validated",
                severity="low",
                category="aes",
                artifact_ids=[],
                explanation=(
                    f"Candidate {payload.candidate_id} reproduced the supplied laboratory reference exactly "
                    f"({record.key_length}-bit AES-{record.mode}). Masked key: {record.masked_key}; "
                    f"fingerprint: {record.key_fingerprint}. Validation does not imply malicious use."
                ),
                recommendation="Record the validated candidate in the report with its masked value and reference the laboratory dataset.",
                confidence=1.0,
                status="open",
                meta={"validation_id": record.validation_id, "manual_validation": True},
            ))
    db.commit()

    custody_service.add_custody_record(
        db, investigation, user, "aes_validated",
        f"AES candidate {payload.candidate_id} validated against laboratory reference: {record.validation_result}.",
        evidence=evidence,
        payload={
            "validation_id": record.validation_id,
            "result": record.validation_result,
            "key_length": record.key_length,
            "mode": record.mode,
            "masked_key": record.masked_key,
            "fingerprint": record.key_fingerprint,
        },
    )
    audit_service.log_action(
        db, user, "aes.validate", "aes_validation", record.validation_id,
        {"candidate_id": payload.candidate_id, "result": record.validation_result,
         "key_length": record.key_length, "mode": record.mode},
        request=request,
    )
    db.refresh(record)
    return ok({
        "validation": _validation_to_dict(record),
        "valid": bool(result.get("valid")),
        "masked_key": result.get("masked_key"),
        "key_fingerprint": result.get("key_fingerprint"),
        "error": result.get("error"),
        "details": result.get("details"),
    })


@router.get("/investigations/{case_id}/aes")
def list_aes(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    records = db.scalars(
        select(AESValidation)
        .where(AESValidation.investigation_id == investigation.id)
        .order_by(AESValidation.created_at.asc())
    ).all()
    return ok([_validation_to_dict(record) for record in records], {"total": len(records)})


@router.get("/aes/{validation_id}")
def get_aes(
    validation_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    record = db.scalar(select(AESValidation).where(AESValidation.validation_id == validation_id))
    if not record:
        raise HTTPException(status_code=404, detail="AES validation not found")
    return ok(_validation_to_dict(record))
