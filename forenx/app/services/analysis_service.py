"""Analysis orchestration service and result reconstruction."""

from __future__ import annotations

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    AESValidation,
    Artifact,
    ArtifactRelationship,
    DetectionFinding,
    EvidenceSource,
    Investigation,
    ThreatScore,
    TimelineEvent,
    User,
)
from ..pipeline import orchestrator
from ..pipeline.result_builder import (
    _result_summary,
    artifact_to_dict,
    build_correlation_matrix,
    finding_to_dict,
    relationship_to_dict,
)
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc
from . import audit_service, custody_service


def run_analysis(
    db: Session,
    investigation: Investigation,
    user: User,
    options: dict | None = None,
    request: Request | None = None,
) -> dict:
    options = options or {}
    query = db.query(EvidenceSource).filter(EvidenceSource.investigation_id == investigation.id)
    if options.get("evidence_ids"):
        requested = set(options["evidence_ids"])
        evidence_sources = [item for item in query.all() if item.evidence_id in requested]
        missing = requested - {item.evidence_id for item in evidence_sources}
        if missing:
            raise HTTPException(status_code=404, detail=f"Evidence not found in this case: {sorted(missing)}")
    else:
        evidence_sources = query.order_by(EvidenceSource.import_timestamp.asc()).all()
    evidence_sources = [item for item in evidence_sources if item.status != "archived"]
    if not evidence_sources:
        raise HTTPException(status_code=400, detail="No analyzable evidence is attached to this investigation")

    try:
        result = orchestrator.run_pipeline(db, investigation, evidence_sources, user, options)
    except Exception as exc:
        audit_service.log_action(
            db, user, "pipeline.failed", "investigation", investigation.case_id,
            {"error": f"{type(exc).__name__}: {exc}"}, request=request,
        )
        raise HTTPException(status_code=422, detail=f"{type(exc).__name__}: {exc}") from exc

    custody_service.add_custody_record(
        db, investigation, user, "evidence_analyzed",
        "Forensic pipeline completed: extraction, linking, detection, scoring and result build.",
        payload={
            "run_id": result.get("analysis_run", {}).get("run_id"),
            "artifacts": result["summary"].get("artifact_count"),
            "relationships": result["summary"].get("relationship_count"),
            "findings": result["summary"].get("finding_count"),
            "threat_score": result["summary"].get("threat_score"),
        },
    )
    audit_service.log_action(
        db, user, "pipeline.run", "investigation", investigation.case_id,
        {
            "run_id": result.get("analysis_run", {}).get("run_id"),
            "evidence": [item.evidence_id for item in evidence_sources],
            "artifacts": result["summary"].get("artifact_count"),
            "findings": result["summary"].get("finding_count"),
            "threat_score": result["summary"].get("threat_score"),
        },
        request=request,
    )
    return result


def _graph_stats(relationships: list[ArtifactRelationship]) -> dict:
    import networkx as nx

    graph = nx.Graph()
    for relationship in relationships:
        graph.add_edge(
            relationship.source_artifact_id,
            relationship.target_artifact_id,
            weight=relationship.confidence,
        )
    components = list(nx.connected_components(graph)) if graph.number_of_nodes() else []
    return {
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
        "components": len(components),
        "largest_component": max((len(c) for c in components), default=0),
        "isolated_nodes": 0,
        "density": round(nx.density(graph), 4) if graph.number_of_nodes() > 1 else 0.0,
    }


def get_current_result(db: Session, investigation: Investigation) -> dict:
    artifacts = db.scalars(
        select(Artifact).where(Artifact.investigation_id == investigation.id)
    ).all()
    artifacts = sorted(artifacts, key=lambda item: (item.timestamp is None, item.timestamp or item.created_at))
    relationships = db.scalars(
        select(ArtifactRelationship).where(ArtifactRelationship.investigation_id == investigation.id)
    ).all()
    findings = db.scalars(
        select(DetectionFinding).where(DetectionFinding.investigation_id == investigation.id)
    ).all()
    timeline = db.scalars(
        select(TimelineEvent)
        .where(TimelineEvent.investigation_id == investigation.id)
        .order_by(TimelineEvent.event_time.asc())
    ).all()
    threat = db.scalar(
        select(ThreatScore)
        .where(ThreatScore.investigation_id == investigation.id)
        .order_by(ThreatScore.computed_at.desc())
    )
    aes_records = db.scalars(
        select(AESValidation)
        .where(AESValidation.investigation_id == investigation.id)
        .order_by(AESValidation.created_at.asc())
    ).all()
    evidence = sorted(investigation.evidence_sources, key=lambda item: item.import_timestamp)

    threat_dict = {
        "score": threat.score if threat else 0.0,
        "level": threat.level if threat else "informational",
        "confidence": threat.confidence if threat else 0.0,
        "factors": json_safe(threat.factors) if threat else [],
        "positive_evidence": json_safe(threat.positive_evidence) if threat else [],
        "negative_evidence": json_safe(threat.negative_evidence) if threat else [],
        "limitations": json_safe(threat.limitations) if threat else ["Pipeline has not been run for this case."],
        "weights": json_safe(threat.weights) if threat else {},
        "computed_at": iso_utc(threat.computed_at) if threat else None,
        "is_proof_of_compromise": False,
    }
    summary = _result_summary(investigation, artifacts, relationships, findings, evidence, threat, timeline)
    summary["graph"] = _graph_stats(relationships)
    summary["warnings"] = []

    recommendations = []
    seen = set()
    for finding in findings:
        if finding.recommendation and finding.recommendation not in seen:
            seen.add(finding.recommendation)
            recommendations.append({"source": finding.rule_key, "text": finding.recommendation})
    recommendations.extend([
        {"source": "general", "text": "Preserve original evidence and verify SHA-256 hashes before and after analysis."},
        {"source": "general", "text": "Corroborate findings with independent evidence before concluding."},
    ])

    return {
        "schema": "forenx.result.v1",
        "generated_at": iso_utc(threat.computed_at) if threat else None,
        "investigation": {
            "case_id": investigation.case_id,
            "name": investigation.name,
            "description": investigation.description,
            "status": investigation.status,
            "severity": investigation.severity,
            "incident_type": investigation.incident_type,
            "incident_date": iso_utc(investigation.incident_date),
            "investigator": investigation.investigator.full_name if investigation.investigator else None,
            "conclusion": investigation.conclusion,
            "notes": investigation.notes,
        },
        "summary": summary,
        "evidence_integrity": [
            {
                "evidence_id": item.evidence_id,
                "filename": item.original_filename,
                "source_category": item.source_category,
                "sha256": item.sha256,
                "reference_sha256": item.reference_sha256,
                "hash_status": item.hash_status,
                "status": item.status,
                "analysis_state": item.analysis_state,
                "synthetic": bool((item.meta or {}).get("synthetic")),
            }
            for item in evidence
        ],
        "artifacts": [artifact_to_dict(item) for item in artifacts],
        "relationships": [relationship_to_dict(item) for item in relationships],
        "findings": [finding_to_dict(item) for item in findings],
        "threat_score": threat_dict,
        "timeline": [
            {
                "id": event.id,
                "event_time": iso_utc(event.event_time),
                "title": event.title,
                "description": event.description,
                "source_category": event.source_category,
                "artifact_type": event.artifact_type,
                "severity": event.severity,
                "confidence": event.confidence,
                "selected_for_report": event.selected_for_report,
                "investigator_note": event.investigator_note,
                "meta": json_safe(event.meta) if event.meta else {},
            }
            for event in timeline
        ],
        "correlation_matrix": build_correlation_matrix(artifacts, relationships, findings),
        "aes_validations": [
            {
                "validation_id": item.validation_id,
                "candidate_id": item.candidate_id,
                "algorithm": item.algorithm,
                "mode": item.mode,
                "key_length": item.key_length,
                "padding": item.padding,
                "validation_result": item.validation_result,
                "confidence": item.confidence,
                "masked_key": item.masked_key,
                "key_fingerprint": item.key_fingerprint,
                "iv_present": item.iv_present,
                "notes": item.notes,
                "created_at": iso_utc(item.created_at),
            }
            for item in aes_records
        ],
        "hypotheses": [
            {
                "hypothesis_id": item.hypothesis_id,
                "description": item.description,
                "confidence": item.confidence,
                "status": item.status,
                "notes": item.notes,
                "evidence": [
                    {
                        "artifact_id": link.artifact.artifact_id if link.artifact else None,
                        "finding_id": link.finding.finding_id if link.finding else None,
                        "stance": link.stance,
                        "note": link.note,
                    }
                    for link in item.evidence_links
                ],
            }
            for item in investigation.hypotheses
        ],
        "recommendations": recommendations,
        "limitations": threat_dict["limitations"],
        "warnings": [],
        "disclaimer": "ForenX findings are investigative aids. A threat score is not proof of compromise.",
    }


def get_timeline(
    db: Session,
    investigation: Investigation,
    *,
    source: str | None = None,
    artifact_type: str | None = None,
    severity: str | None = None,
    start=None,
    end=None,
    selected: bool | None = None,
    search: str | None = None,
) -> list[dict]:
    query = select(TimelineEvent).where(TimelineEvent.investigation_id == investigation.id)
    if source:
        query = query.where(TimelineEvent.source_category == source)
    if artifact_type:
        query = query.where(TimelineEvent.artifact_type == artifact_type)
    if severity:
        query = query.where(TimelineEvent.severity == severity)
    if start is not None:
        query = query.where(TimelineEvent.event_time >= start)
    if end is not None:
        query = query.where(TimelineEvent.event_time <= end)
    if selected is not None:
        query = query.where(TimelineEvent.selected_for_report == selected)
    if search:
        like = f"%{search}%"
        query = query.where(TimelineEvent.title.ilike(like) | TimelineEvent.description.ilike(like))
    events = db.scalars(query.order_by(TimelineEvent.event_time.asc())).all()
    return [
        {
            "id": event.id,
            "event_time": iso_utc(event.event_time),
            "title": event.title,
            "description": event.description,
            "source_category": event.source_category,
            "artifact_type": event.artifact_type,
            "severity": event.severity,
            "confidence": event.confidence,
            "selected_for_report": event.selected_for_report,
            "investigator_note": event.investigator_note,
            "artifact_id": event.meta.get("artifact_id") if event.meta else None,
            "evidence_id": event.meta.get("evidence_id") if event.meta else None,
            "original_timestamp": event.meta.get("original_timestamp") if event.meta else None,
            "timezone": event.meta.get("timezone") if event.meta else None,
        }
        for event in events
    ]
