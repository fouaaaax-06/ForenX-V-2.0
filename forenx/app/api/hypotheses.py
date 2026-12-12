"""Hypothesis management API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Artifact, DetectionFinding, Hypothesis, HypothesisEvidence, Investigation, User
from ..schemas import HypothesisCreate, HypothesisEvidenceCreate, HypothesisUpdate
from ..security.deps import ensure_can_modify, ensure_not_closed, get_current_user, get_investigation_for_user, require_write
from ..services import audit_service
from ..utils.timeutils import iso_utc
from .common import ok

router = APIRouter(prefix="/api", tags=["Hypotheses"])

STATUSES = ("proposed", "supported", "contradicted", "inconclusive")


def _hypothesis_to_dict(hypothesis: Hypothesis) -> dict:
    return {
        "id": hypothesis.id,
        "hypothesis_id": hypothesis.hypothesis_id,
        "case_id": hypothesis.investigation.case_id if hypothesis.investigation else None,
        "description": hypothesis.description,
        "confidence": hypothesis.confidence,
        "status": hypothesis.status,
        "notes": hypothesis.notes,
        "created_at": iso_utc(hypothesis.created_at),
        "updated_at": iso_utc(hypothesis.updated_at),
        "evidence": [
            {
                "id": link.id,
                "artifact_id": link.artifact.artifact_id if link.artifact else None,
                "finding_id": link.finding.finding_id if link.finding else None,
                "stance": link.stance,
                "note": link.note,
                "created_at": iso_utc(link.created_at),
            }
            for link in hypothesis.evidence_links
        ],
    }


@router.get("/investigations/{case_id}/hypotheses")
def list_hypotheses(
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    items = sorted(investigation.hypotheses, key=lambda item: item.created_at)
    return ok([_hypothesis_to_dict(item) for item in items], {"total": len(items)})


@router.post("/investigations/{case_id}/hypotheses")
def create_hypothesis(
    payload: HypothesisCreate,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(require_write),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    if payload.status not in STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {STATUSES}")
    count = len(investigation.hypotheses)
    hypothesis = Hypothesis(
        hypothesis_id=f"HYP-{investigation.id:04d}-{count + 1:02d}",
        investigation_id=investigation.id,
        description=payload.description,
        confidence=payload.confidence,
        status=payload.status,
        notes=payload.notes,
    )
    db.add(hypothesis)
    db.commit()
    db.refresh(hypothesis)
    audit_service.log_action(
        db, user, "hypothesis.create", "hypothesis", hypothesis.hypothesis_id,
        {"confidence": hypothesis.confidence, "status": hypothesis.status}, request=request,
    )
    return ok(_hypothesis_to_dict(hypothesis))


def _get_hypothesis(db: Session, hypothesis_id: str) -> Hypothesis:
    hypothesis = db.scalar(select(Hypothesis).where(Hypothesis.hypothesis_id == hypothesis_id))
    if not hypothesis:
        raise HTTPException(status_code=404, detail="Hypothesis not found")
    return hypothesis


@router.patch("/hypotheses/{hypothesis_id}")
def update_hypothesis(
    hypothesis_id: str,
    payload: HypothesisUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    hypothesis = _get_hypothesis(db, hypothesis_id)
    ensure_can_modify(hypothesis.investigation, user)
    ensure_not_closed(hypothesis.investigation)
    changes = payload.model_dump(exclude_unset=True)
    if "status" in changes and changes["status"] not in STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {STATUSES}")
    for field, value in changes.items():
        setattr(hypothesis, field, value)
    db.commit()
    audit_service.log_action(
        db, user, "hypothesis.update", "hypothesis", hypothesis.hypothesis_id,
        {"fields": sorted(changes)}, request=request,
    )
    return ok(_hypothesis_to_dict(hypothesis))


@router.delete("/hypotheses/{hypothesis_id}")
def delete_hypothesis(
    hypothesis_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    hypothesis = _get_hypothesis(db, hypothesis_id)
    ensure_can_modify(hypothesis.investigation, user)
    ensure_not_closed(hypothesis.investigation)
    investigation = hypothesis.investigation
    db.delete(hypothesis)
    db.commit()
    audit_service.log_action(
        db, user, "hypothesis.delete", "hypothesis", hypothesis_id, request=request,
    )
    return ok({"deleted": hypothesis_id, "case_id": investigation.case_id})


@router.post("/hypotheses/{hypothesis_id}/evidence")
def link_evidence(
    hypothesis_id: str,
    payload: HypothesisEvidenceCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    hypothesis = _get_hypothesis(db, hypothesis_id)
    ensure_can_modify(hypothesis.investigation, user)
    ensure_not_closed(hypothesis.investigation)
    if payload.stance not in ("supports", "contradicts"):
        raise HTTPException(status_code=422, detail="stance must be 'supports' or 'contradicts'")
    if not payload.artifact_id and not payload.finding_id:
        raise HTTPException(status_code=422, detail="Provide artifact_id or finding_id")

    artifact = None
    finding = None
    if payload.artifact_id:
        artifact = db.scalar(select(Artifact).where(
            Artifact.artifact_id == payload.artifact_id,
            Artifact.investigation_id == hypothesis.investigation_id,
        ))
        if not artifact:
            raise HTTPException(status_code=404, detail="Artifact not found in this investigation")
    if payload.finding_id:
        finding = db.scalar(select(DetectionFinding).where(
            DetectionFinding.finding_id == payload.finding_id,
            DetectionFinding.investigation_id == hypothesis.investigation_id,
        ))
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found in this investigation")

    existing = db.scalar(select(HypothesisEvidence).where(
        HypothesisEvidence.hypothesis_id == hypothesis.id,
        HypothesisEvidence.artifact_id == (artifact.id if artifact else None),
        HypothesisEvidence.finding_id == (finding.id if finding else None),
        HypothesisEvidence.stance == payload.stance,
    ))
    if existing:
        raise HTTPException(status_code=409, detail="This evidence is already linked with the same stance")

    link = HypothesisEvidence(
        hypothesis_id=hypothesis.id,
        artifact_id=artifact.id if artifact else None,
        finding_id=finding.id if finding else None,
        stance=payload.stance,
        note=payload.note,
    )
    db.add(link)
    db.commit()
    db.refresh(link)
    audit_service.log_action(
        db, user, "hypothesis.link_evidence", "hypothesis", hypothesis.hypothesis_id,
        {"stance": payload.stance, "artifact": payload.artifact_id, "finding": payload.finding_id},
        request=request,
    )
    return ok(_hypothesis_to_dict(hypothesis))


@router.delete("/hypotheses/{hypothesis_id}/evidence/{link_id}")
def unlink_evidence(
    hypothesis_id: str,
    link_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    hypothesis = _get_hypothesis(db, hypothesis_id)
    ensure_can_modify(hypothesis.investigation, user)
    ensure_not_closed(hypothesis.investigation)
    link = db.get(HypothesisEvidence, link_id)
    if not link or link.hypothesis_id != hypothesis.id:
        raise HTTPException(status_code=404, detail="Hypothesis evidence link not found")
    db.delete(link)
    db.commit()
    audit_service.log_action(
        db, user, "hypothesis.unlink_evidence", "hypothesis", hypothesis.hypothesis_id,
        {"link_id": link_id}, request=request,
    )
    return ok(_hypothesis_to_dict(hypothesis))


