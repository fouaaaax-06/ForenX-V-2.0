"""Pipeline, artifact, timeline, detection and threat API."""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import (
    Artifact,
    ArtifactRelationship,
    DetectionFinding,
    DetectionRule,
    EvidenceSource,
    Investigation,
    ThreatScore,
    TimelineEvent,
    User,
)
from ..pipeline import detection_engine
from ..pipeline.detection_rules import SEVERITY_ORDER
from ..pipeline.result_builder import artifact_to_dict, finding_to_dict, relationship_to_dict
from ..pipeline.threat_scoring import compute_threat_score
from ..schemas import ArtifactNoteUpdate, FindingUpdate, PipelineRunRequest, RuleUpdateRequest, ScoringWeightsUpdate, TimelineEventUpdate
from ..security.deps import (
    ensure_can_modify,
    ensure_not_closed,
    get_current_user,
    get_investigation_for_user,
    require_roles,
    require_write,
)
from ..services import analysis_service, audit_service, config_service
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc, parse_timestamp
from .common import ok, page_meta

router = APIRouter(prefix="/api", tags=["Forensic Pipeline"])


# ----------------------------------------------------------------- pipeline
@router.post("/investigations/{case_id}/pipeline/run")
def run_pipeline(
    payload: PipelineRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(require_write),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    result = analysis_service.run_analysis(
        db, investigation, user,
        options={
            "evidence_ids": payload.evidence_ids,
            "time_window_seconds": payload.time_window_seconds,
            "min_relationship_confidence": payload.min_relationship_confidence,
            "replace_existing": payload.replace_existing,
            "notes": payload.notes,
        },
        request=request,
    )
    return ok(result)


@router.get("/investigations/{case_id}/result")
def get_result(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    return ok(analysis_service.get_current_result(db, investigation))


# ---------------------------------------------------------------- artifacts
@router.get("/investigations/{case_id}/artifacts")
def list_artifacts(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    artifact_type: str | None = None,
    source_category: str | None = None,
    evidence_id: str | None = None,
    suspicious: bool | None = None,
    search: str | None = None,
    pid: int | None = None,
    file_path: str | None = None,
    ip: str | None = None,
    domain: str | None = None,
    start: str | None = None,
    end: str | None = None,
    sort: str = Query("timestamp_desc", pattern="^(timestamp_asc|timestamp_desc|confidence_desc)$"),
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    query = select(Artifact).where(Artifact.investigation_id == investigation.id)
    if artifact_type:
        query = query.where(Artifact.artifact_type == artifact_type)
    if evidence_id:
        query = query.join(EvidenceSource).where(EvidenceSource.evidence_id == evidence_id)
    if source_category:
        if not evidence_id:
            query = query.join(EvidenceSource)
        query = query.where(EvidenceSource.source_category == source_category)
    if suspicious is not None:
        query = query.where(Artifact.is_suspicious == suspicious)
    if pid is not None:
        query = query.where(Artifact.pid == pid)
    if file_path:
        query = query.where(Artifact.file_path.ilike(f"%{file_path}%"))
    if ip:
        query = query.where(Artifact.ip_address.ilike(f"%{ip}%"))
    if domain:
        query = query.where(Artifact.domain.ilike(f"%{domain}%"))
    if start:
        parsed = parse_timestamp(start)[0]
        if parsed is None:
            raise HTTPException(status_code=422, detail="Invalid start timestamp")
        query = query.where(Artifact.timestamp >= parsed)
    if end:
        parsed = parse_timestamp(end)[0]
        if parsed is None:
            raise HTTPException(status_code=422, detail="Invalid end timestamp")
        query = query.where(Artifact.timestamp <= parsed)
    if search:
        like = f"%{search}%"
        query = query.where(or_(
            Artifact.process_name.ilike(like),
            Artifact.file_path.ilike(like),
            Artifact.domain.ilike(like),
            Artifact.ip_address.ilike(like),
            Artifact.username.ilike(like),
            Artifact.artifact_id.ilike(like),
        ))
    total = len(db.scalars(query).all())
    if sort == "timestamp_asc":
        query = query.order_by(Artifact.timestamp.asc())
    elif sort == "confidence_desc":
        query = query.order_by(Artifact.confidence.desc())
    else:
        query = query.order_by(Artifact.timestamp.desc())
    rows = db.scalars(query.offset((page - 1) * page_size).limit(page_size)).all()
    return ok([artifact_to_dict(row) for row in rows], page_meta(total, page, page_size))


@router.get("/investigations/{case_id}/artifacts/export")
def export_artifacts(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    artifacts = db.scalars(
        select(Artifact).where(Artifact.investigation_id == investigation.id).order_by(Artifact.timestamp.asc())
    ).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["artifact_id", "type", "timestamp_utc", "original_timestamp", "timezone", "evidence_id",
                     "source_category", "process", "pid", "ppid", "file_path", "sha256", "user", "ip", "port",
                     "domain", "action", "suspicious", "confidence"])
    for item in artifacts:
        writer.writerow([
            item.artifact_id, item.artifact_type, iso_utc(item.timestamp), item.original_timestamp,
            item.timezone, item.evidence_source.evidence_id if item.evidence_source else "",
            item.evidence_source.source_category if item.evidence_source else "",
            item.process_name, item.pid, item.ppid, item.file_path, item.file_hash, item.username,
            item.ip_address, item.port, item.domain, item.action, item.is_suspicious, item.confidence,
        ])
    return Response(
        output.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{investigation.case_id}_artifacts.csv"'},
    )


@router.patch("/investigations/{case_id}/artifacts/{artifact_id}")
def update_artifact_note(
    artifact_id: str,
    payload: ArtifactNoteUpdate,
    request: Request,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    artifact = db.scalar(select(Artifact).where(
        Artifact.investigation_id == investigation.id,
        Artifact.artifact_id == artifact_id,
    ))
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    meta = dict(artifact.meta or {})
    meta["investigator_note"] = payload.note
    artifact.meta = meta
    db.commit()
    audit_service.log_action(
        db, user, "artifact.note", "artifact", artifact.artifact_id,
        {"note_length": len(payload.note)}, request=request,
    )
    return ok(artifact_to_dict(artifact, include_raw=True))


@router.get("/investigations/{case_id}/artifacts/{artifact_id}")
def get_artifact(
    case_id: str,
    artifact_id: str,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    artifact = db.scalar(select(Artifact).where(
        Artifact.investigation_id == investigation.id,
        Artifact.artifact_id == artifact_id,
    ))
    if not artifact:
        raise HTTPException(status_code=404, detail="Artifact not found")
    relationships = db.scalars(select(ArtifactRelationship).where(
        ArtifactRelationship.investigation_id == investigation.id,
        or_(
            ArtifactRelationship.source_artifact_id == artifact.id,
            ArtifactRelationship.target_artifact_id == artifact.id,
        ),
    )).all()
    findings = [
        finding_to_dict(finding) for finding in investigation.findings
        if artifact.artifact_id in (finding.artifact_ids or [])
    ]
    timeline = [
        {
            "id": event.id,
            "event_time": iso_utc(event.event_time),
            "title": event.title,
            "severity": event.severity,
            "selected_for_report": event.selected_for_report,
        }
        for event in investigation.timeline_events if event.artifact_id == artifact.id
    ]
    return ok({
        "artifact": artifact_to_dict(artifact, include_raw=True),
        "provenance": {
            "evidence_id": artifact.evidence_source.evidence_id if artifact.evidence_source else None,
            "original_filename": artifact.evidence_source.original_filename if artifact.evidence_source else None,
            "source_category": artifact.evidence_source.source_category if artifact.evidence_source else None,
            "sha256": artifact.evidence_source.sha256 if artifact.evidence_source else None,
            "hash_status": artifact.evidence_source.hash_status if artifact.evidence_source else None,
            "storage_path": artifact.evidence_source.storage_path if artifact.evidence_source else None,
            "source_analyzer": artifact.source_analyzer,
        },
        "related": [relationship_to_dict(item) for item in relationships],
        "findings": findings,
        "timeline": timeline,
    })


@router.get("/investigations/{case_id}/relationships")
def get_relationships(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    relationships = db.scalars(
        select(ArtifactRelationship).where(ArtifactRelationship.investigation_id == investigation.id)
    ).all()
    artifacts = {item.id: item for item in investigation.artifacts}
    nodes = []
    seen = set()
    for relationship in relationships:
        for artifact in (relationship.source_artifact, relationship.target_artifact):
            if artifact and artifact.id not in seen:
                seen.add(artifact.id)
                nodes.append({
                    "id": artifact.artifact_id,
                    "label": artifact.process_name or (artifact.file_path.split("\\")[-1] if artifact.file_path else None)
                             or artifact.domain or artifact.ip_address or artifact.artifact_type,
                    "type": artifact.artifact_type,
                    "category": artifact.evidence_source.source_category if artifact.evidence_source else "unknown",
                    "suspicious": artifact.is_suspicious,
                    "confidence": artifact.confidence,
                    "timestamp": iso_utc(artifact.timestamp),
                    "severity": "high" if artifact.is_suspicious else "informational",
                })
    edges = [
        {
            "id": relationship.id,
            "source": relationship.source_artifact.artifact_id,
            "target": relationship.target_artifact.artifact_id,
            "type": relationship.relationship_type,
            "confidence": relationship.confidence,
            "delta_seconds": relationship.time_delta_seconds,
            "explanation": relationship.explanation,
        }
        for relationship in relationships
        if relationship.source_artifact and relationship.target_artifact
    ]
    return ok({
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "isolated": max(0, len(artifacts) - len(nodes)),
            "types": sorted({edge["type"] for edge in edges}),
        },
    })


# ----------------------------------------------------------------- timeline
@router.get("/investigations/{case_id}/timeline")
def get_timeline(
    source: str | None = None,
    artifact_type: str | None = None,
    severity: str | None = None,
    start: str | None = None,
    end: str | None = None,
    selected: bool | None = None,
    search: str | None = None,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    start_dt = parse_timestamp(start)[0] if start else None
    end_dt = parse_timestamp(end)[0] if end else None
    if start and start_dt is None:
        raise HTTPException(status_code=422, detail="Invalid start timestamp")
    if end and end_dt is None:
        raise HTTPException(status_code=422, detail="Invalid end timestamp")
    events = analysis_service.get_timeline(
        db, investigation,
        source=source, artifact_type=artifact_type, severity=severity,
        start=start_dt, end=end_dt, selected=selected, search=search,
    )
    return ok(events, {"total": len(events)})


@router.get("/investigations/{case_id}/timeline/export")
def export_timeline(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    events = analysis_service.get_timeline(db, investigation)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["time_utc", "source", "artifact_type", "severity", "confidence", "title", "description",
                     "selected_for_report", "investigator_note"])
    for event in events:
        writer.writerow([event["event_time"], event["source_category"], event["artifact_type"], event["severity"],
                         event["confidence"], event["title"], event["description"],
                         event["selected_for_report"], event["investigator_note"]])
    return Response(
        output.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{investigation.case_id}_timeline.csv"'},
    )


@router.patch("/timeline/{event_id}")
def update_timeline_event(
    event_id: int,
    payload: TimelineEventUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    event = db.get(TimelineEvent, event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Timeline event not found")
    investigation = db.get(Investigation, event.investigation_id)
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(event, field, value)
    db.commit()
    audit_service.log_action(
        db, user, "timeline.update", "timeline_event", str(event.id), changes, request=request,
    )
    return ok({
        "id": event.id,
        "selected_for_report": event.selected_for_report,
        "investigator_note": event.investigator_note,
    })


# ----------------------------------------------------------------- findings
@router.get("/investigations/{case_id}/findings")
def list_findings(
    severity: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    findings = list(investigation.findings)
    if severity:
        findings = [item for item in findings if item.severity == severity]
    if status:
        findings = [item for item in findings if item.status == status]
    findings.sort(key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), -item.confidence))
    return ok([finding_to_dict(item) for item in findings], {"total": len(findings)})


@router.get("/investigations/{case_id}/findings/export")
def export_findings(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["finding_id", "rule", "name", "severity", "category", "confidence", "status",
                     "artifact_ids", "explanation", "recommendation", "notes"])
    for finding in investigation.findings:
        writer.writerow([finding.finding_id, finding.rule_key, finding.rule_name, finding.severity,
                         finding.category, finding.confidence, finding.status,
                         ";".join(finding.artifact_ids or []), finding.explanation,
                         finding.recommendation, finding.notes])
    return Response(
        output.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{investigation.case_id}_findings.csv"'},
    )


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    finding = db.scalar(select(DetectionFinding).where(DetectionFinding.finding_id == finding_id))
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    investigation = db.get(Investigation, finding.investigation_id)
    ensure_can_modify(investigation, user)
    ensure_not_closed(investigation)
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(finding, field, value)
    db.commit()
    audit_service.log_action(
        db, user, "finding.update", "finding", finding.finding_id,
        {"fields": changes}, request=request,
    )
    return ok(finding_to_dict(finding))


# ------------------------------------------------------------------- threat
@router.get("/investigations/{case_id}/threat-score")
def get_threat_score(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    threat = db.scalar(
        select(ThreatScore)
        .where(ThreatScore.investigation_id == investigation.id)
        .order_by(ThreatScore.computed_at.desc())
    )
    if not threat:
        raise HTTPException(status_code=404, detail="No threat score has been computed; run the pipeline first")
    return ok({
        "score": threat.score,
        "level": threat.level,
        "confidence": threat.confidence,
        "factors": json_safe(threat.factors) if threat.factors else [],
        "positive_evidence": json_safe(threat.positive_evidence) if threat.positive_evidence else [],
        "negative_evidence": json_safe(threat.negative_evidence) if threat.negative_evidence else [],
        "limitations": json_safe(threat.limitations) if threat.limitations else [],
        "weights": json_safe(threat.weights) if threat.weights else {},
        "computed_at": iso_utc(threat.computed_at),
        "is_proof_of_compromise": False,
    })


@router.get("/investigations/{case_id}/correlation-matrix")
def get_correlation_matrix(
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    result = analysis_service.get_current_result(db, investigation)
    return ok(result["correlation_matrix"], {"total": len(result["correlation_matrix"])})


# -------------------------------------------------------------------- rules
@router.get("/detection-rules")
def list_rules(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    rules = db.scalars(select(DetectionRule).order_by(DetectionRule.rule_key.asc())).all()
    return ok([
        {
            "id": rule.id,
            "rule_key": rule.rule_key,
            "name": rule.name,
            "description": rule.description,
            "category": rule.category,
            "severity": rule.severity,
            "conditions": json_safe(rule.conditions) if rule.conditions else {},
            "required_artifacts": rule.required_artifacts or [],
            "confidence": rule.confidence,
            "explanation": rule.explanation,
            "recommendation": rule.recommendation,
            "enabled": rule.enabled,
            "builtin": rule.builtin,
            "version": rule.version,
        }
        for rule in rules
    ])


@router.patch("/detection-rules/{rule_key}")
def update_rule(
    rule_key: str,
    payload: RuleUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_key == rule_key))
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(rule, field, value)
    db.commit()
    audit_service.log_action(
        db, admin, "rule.update", "detection_rule", rule_key, changes, request=request,
    )
    return ok({"rule_key": rule.rule_key, "enabled": rule.enabled, "severity": rule.severity,
               "confidence": rule.confidence, "conditions": json_safe(rule.conditions)})


@router.get("/investigations/{case_id}/detection-rules/test")
def test_rule_for_case(
    case_id: str,
    rule_key: str = Query(...),
    db: Session = Depends(get_db),
    investigation: Investigation = Depends(get_investigation_for_user),
    user: User = Depends(get_current_user),
):
    artifacts = [artifact_to_dict(item) for item in investigation.artifacts]
    relationships = [relationship_to_dict(item) for item in investigation.relationships]
    try:
        result = detection_engine.test_single_rule(db, rule_key, artifacts, relationships)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return ok(result)


# ------------------------------------------------------------------ scoring
@router.get("/settings/scoring")
def get_scoring(
    user: User = Depends(get_current_user),
):
    return ok({"weights": config_service.get_scoring_weights()})


@router.put("/settings/scoring")
def update_scoring(
    payload: ScoringWeightsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    weights = config_service.update_scoring_weights(payload.weights)
    audit_service.log_action(
        db, admin, "settings.scoring", "settings", "scoring", weights, request=request,
    )
    return ok({"weights": weights})


@router.post("/settings/scoring/reset")
def reset_scoring(
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles("admin")),
):
    weights = config_service.reset_scoring_weights()
    audit_service.log_action(db, admin, "settings.scoring_reset", "settings", "scoring", request=request)
    return ok({"weights": weights})
