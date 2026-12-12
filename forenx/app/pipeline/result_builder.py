"""Pipeline stage 7 — unified result builder and persistence."""

from __future__ import annotations

from collections import Counter
from typing import Any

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
)
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc, utcnow
from .detection_rules import SEVERITY_ORDER

_SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def artifact_to_dict(artifact: Artifact, include_raw: bool = False) -> dict:
    data = {
        "id": artifact.id,
        "artifact_id": artifact.artifact_id,
        "case_id": artifact.investigation.case_id if artifact.investigation else None,
        "source_evidence_id": artifact.evidence_source.evidence_id if artifact.evidence_source else None,
        "source_category": artifact.evidence_source.source_category if artifact.evidence_source else None,
        "artifact_type": artifact.artifact_type,
        "timestamp": iso_utc(artifact.timestamp),
        "original_timestamp": artifact.original_timestamp,
        "timezone": artifact.timezone,
        "process_name": artifact.process_name,
        "pid": artifact.pid,
        "ppid": artifact.ppid,
        "file_path": artifact.file_path,
        "file_hash": artifact.file_hash,
        "username": artifact.username,
        "ip_address": artifact.ip_address,
        "port": artifact.port,
        "domain": artifact.domain,
        "protocol": artifact.protocol,
        "action": artifact.action,
        "network": json_safe(artifact.network) if artifact.network else None,
        "metadata": json_safe(artifact.meta) if artifact.meta else {},
        "confidence": artifact.confidence,
        "source_analyzer": artifact.source_analyzer,
        "is_suspicious": artifact.is_suspicious,
        "suspicion_reasons": artifact.suspicion_reasons or [],
        "created_at": iso_utc(artifact.created_at),
    }
    if include_raw:
        data["raw"] = json_safe(artifact.raw) if artifact.raw else {}
    return data


def finding_to_dict(finding: DetectionFinding) -> dict:
    return {
        "id": finding.id,
        "finding_id": finding.finding_id,
        "rule_key": finding.rule_key,
        "rule_name": finding.rule_name,
        "severity": finding.severity,
        "category": finding.category,
        "artifact_ids": finding.artifact_ids or [],
        "explanation": finding.explanation,
        "recommendation": finding.recommendation,
        "confidence": finding.confidence,
        "status": finding.status,
        "notes": finding.notes,
        "meta": json_safe(finding.meta) if finding.meta else {},
        "created_at": iso_utc(finding.created_at),
    }


def relationship_to_dict(relationship: ArtifactRelationship) -> dict:
    return {
        "id": relationship.id,
        "source_artifact_id": relationship.source_artifact.artifact_id if relationship.source_artifact else None,
        "target_artifact_id": relationship.target_artifact.artifact_id if relationship.target_artifact else None,
        "source_label": _artifact_label(relationship.source_artifact),
        "target_label": _artifact_label(relationship.target_artifact),
        "relationship_type": relationship.relationship_type,
        "criteria": json_safe(relationship.criteria) if relationship.criteria else {},
        "time_delta_seconds": relationship.time_delta_seconds,
        "confidence": relationship.confidence,
        "explanation": relationship.explanation,
    }


def _artifact_label(artifact: Artifact | None) -> str:
    if not artifact:
        return "unknown"
    if artifact.artifact_type == "process":
        return f"{artifact.process_name or 'process'} (PID {artifact.pid})"
    if artifact.file_path:
        return artifact.file_path.split("\\")[-1].split("/")[-1]
    if artifact.domain:
        return artifact.domain
    if artifact.ip_address:
        return f"{artifact.ip_address}:{artifact.port or ''}".rstrip(":")
    return artifact.artifact_type


def _timeline_title(artifact: Artifact) -> str:
    meta = artifact.meta or {}
    artifact_type = artifact.artifact_type
    if artifact_type == "process":
        return f"Process observed: {artifact.process_name or 'unknown'} (PID {artifact.pid})"
    if artifact_type == "network_connection":
        endpoint = f"{artifact.ip_address or 'unknown'}:{artifact.port or ''}".rstrip(":")
        return f"Network connection: {endpoint}"
    if artifact_type == "file" or artifact_type == "executable":
        return f"File artifact: {_artifact_label(artifact)}"
    if artifact_type == "browser_history":
        return f"Browser visit: {artifact.domain or meta.get('url') or 'unknown'}"
    if artifact_type == "browser_download":
        return f"Browser download: {meta.get('filename') or _artifact_label(artifact)}"
    if artifact_type == "browser_login":
        return f"Browser login record: {artifact.domain or 'unknown origin'}"
    if artifact_type == "wifi_event":
        return f"Wi-Fi {meta.get('event_type') or 'event'}: {meta.get('ssid') or 'unknown SSID'}"
    if artifact_type == "router_config_change":
        return f"Router config {artifact.action or 'change'}: {artifact.file_path or 'directive'}"
    if artifact_type == "firewall_event":
        return f"Firewall {artifact.action or 'event'}: {artifact.ip_address or 'unknown'}:{artifact.port or ''}".rstrip(":")
    if artifact_type == "aes_validation":
        return f"AES candidate {meta.get('candidate_id')}: {artifact.action or 'result'}"
    if artifact_type == "module":
        return f"Module loaded: {_artifact_label(artifact)}"
    if artifact_type == "text_event":
        return "Text/log event"
    return f"{artifact_type.replace('_', ' ').title()} event"


def _timeline_description(artifact: Artifact) -> str:
    parts = []
    if artifact.process_name:
        parts.append(f"Process {artifact.process_name} (PID {artifact.pid}, PPID {artifact.ppid})")
    if artifact.file_path:
        parts.append(f"Path: {artifact.file_path}")
    if artifact.ip_address:
        parts.append(f"Endpoint: {artifact.ip_address}:{artifact.port or ''}".rstrip(":"))
    if artifact.domain:
        parts.append(f"Domain: {artifact.domain}")
    if artifact.username:
        parts.append(f"User: {artifact.username}")
    if artifact.file_hash:
        parts.append(f"SHA-256/other hash: {artifact.file_hash}")
    reasons = artifact.suspicion_reasons or []
    if reasons:
        parts.append("Indicators: " + "; ".join(reasons[:4]))
    parts.append(f"Confidence: {artifact.confidence:.2f}")
    return " · ".join(parts)


def _artifact_severity(artifact: Artifact, findings: list[DetectionFinding]) -> str:
    matches = [f for f in findings if artifact.artifact_id in (f.artifact_ids or [])]
    if matches:
        return max(matches, key=lambda f: _SEVERITY_RANK.get(f.severity, 0)).severity
    return "low" if artifact.is_suspicious else "informational"


def build_timeline(
    artifacts: list[Artifact],
    findings: list[DetectionFinding],
    auto_select: int = 15,
) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    for artifact in artifacts:
        if artifact.timestamp is None:
            continue
        severity = _artifact_severity(artifact, findings)
        events.append(
            TimelineEvent(
                investigation_id=artifact.investigation_id,
                artifact_id=artifact.id,
                event_time=artifact.timestamp,
                title=_timeline_title(artifact),
                description=_timeline_description(artifact),
                source_category=artifact.evidence_source.source_category if artifact.evidence_source else "unknown",
                artifact_type=artifact.artifact_type,
                severity=severity,
                confidence=artifact.confidence,
                selected_for_report=False,
                meta={
                    "artifact_id": artifact.artifact_id,
                    "evidence_id": artifact.evidence_source.evidence_id if artifact.evidence_source else None,
                    "original_timestamp": artifact.original_timestamp,
                    "timezone": artifact.timezone,
                },
            )
        )
    events.sort(key=lambda event: event.event_time)
    # Auto-select the most significant events for the report draft.
    ranked = sorted(
        events,
        key=lambda event: (
            _SEVERITY_RANK.get(event.severity, 0),
            event.confidence,
        ),
        reverse=True,
    )[:auto_select]
    for event in ranked:
        event.selected_for_report = True
    return events


def build_correlation_matrix(artifacts: list[Artifact], relationships: list[ArtifactRelationship], findings: list[DetectionFinding]) -> list[dict]:
    finding_by_artifact: dict[str, list[DetectionFinding]] = {}
    for finding in findings:
        for artifact_id in finding.artifact_ids or []:
            finding_by_artifact.setdefault(artifact_id, []).append(finding)

    parent_by_child: dict[str, Artifact] = {}
    for relationship in relationships:
        if relationship.relationship_type == "parent_child" and relationship.target_artifact:
            parent_by_child[relationship.target_artifact.artifact_id] = relationship.source_artifact

    rows = []
    for artifact in artifacts:
        if artifact.timestamp is None:
            continue
        matches = finding_by_artifact.get(artifact.artifact_id, [])
        parent = parent_by_child.get(artifact.artifact_id)
        meta = artifact.meta or {}
        interpretation = meta.get("interpretation")
        if not interpretation:
            interpretation = {
                "process": "Process observed in memory evidence; execution intent is not established.",
                "network_connection": "Endpoint attributed to a process; destination reputation is not implied.",
                "browser_download": "Download record; execution is not proven by this record alone.",
                "browser_history": "Browser visit metadata; user intent is not established.",
                "wifi_event": meta.get("interpretation") or "Wi-Fi event; see event type for proof-of-use caveat.",
                "router_config_change": "Configuration difference; validate against change control.",
                "aes_validation": "Laboratory key validation result; not evidence of malicious encryption.",
            }.get(artifact.artifact_type, "Imported artifact; interpretation requires investigator review.")
        network = ""
        if artifact.ip_address:
            network = f"{artifact.ip_address}:{artifact.port or ''}".rstrip(":")
        rows.append({
            "artifact_id": artifact.artifact_id,
            "event": _timeline_title(artifact),
            "source": artifact.evidence_source.source_category if artifact.evidence_source else "unknown",
            "artifact_type": artifact.artifact_type,
            "timestamp": iso_utc(artifact.timestamp),
            "process": f"{artifact.process_name} ({artifact.pid})" if artifact.process_name else "",
            "parent_process": f"{parent.process_name} ({parent.pid})" if parent else "",
            "file": artifact.file_path or "",
            "network": network,
            "user_context": artifact.username or "",
            "detection": ", ".join(sorted({f.rule_name for f in matches})) if matches else "",
            "interpretation": interpretation,
            "confidence": artifact.confidence,
            "severity": _artifact_severity(artifact, findings),
            "note": "",
        })
    rows.sort(key=lambda row: row["timestamp"] or "")
    return rows


def _result_summary(investigation: Investigation, artifacts, relationships, findings, evidence, threat, timeline) -> dict:
    verified = sum(1 for item in evidence if item.hash_status == "verified")
    unverified = sum(1 for item in evidence if item.hash_status in ("unverified", "mismatch"))
    by_type = Counter(artifact.artifact_type for artifact in artifacts)
    by_severity = Counter(finding.severity for finding in findings)
    by_source = Counter(item.source_category for item in evidence)
    return {
        "case_id": investigation.case_id,
        "case_name": investigation.name,
        "status": investigation.status,
        "severity": investigation.severity,
        "evidence_count": len(evidence),
        "verified_evidence": verified,
        "unverified_evidence": unverified,
        "artifact_count": len(artifacts),
        "suspicious_artifact_count": sum(1 for artifact in artifacts if artifact.is_suspicious),
        "relationship_count": len(relationships),
        "finding_count": len(findings),
        "open_finding_count": sum(1 for finding in findings if finding.status == "open"),
        "high_risk_findings": sum(1 for finding in findings if finding.severity in ("high", "critical")),
        "timeline_event_count": len(timeline),
        "selected_timeline_events": sum(1 for event in timeline if event.selected_for_report),
        "threat_score": threat.score if threat else None,
        "threat_level": threat.level if threat else None,
        "artifacts_by_type": dict(by_type),
        "findings_by_severity": dict(by_severity),
        "evidence_by_category": dict(by_source),
        "aes_validated_count": sum(
            1 for artifact in artifacts
            if artifact.artifact_type == "aes_validation"
            and ((artifact.meta or {}).get("validation") or {}).get("valid")
        ),
    }


def build_and_persist(
    db: Session,
    investigation: Investigation,
    evidence_sources: list[EvidenceSource],
    artifacts: list[dict],
    relationships: list[dict],
    findings: list[dict],
    threat: dict,
    options: dict | None = None,
    warnings: list[str] | None = None,
    graph_stats: dict | None = None,
) -> dict:
    options = options or {}
    warnings = warnings or []
    replace = options.get("replace_existing", True)

    if replace:
        db.query(ArtifactRelationship).filter(ArtifactRelationship.investigation_id == investigation.id).delete(synchronize_session=False)
        db.query(DetectionFinding).filter(DetectionFinding.investigation_id == investigation.id).delete(synchronize_session=False)
        db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation.id).delete(synchronize_session=False)
        db.query(ThreatScore).filter(ThreatScore.investigation_id == investigation.id).delete(synchronize_session=False)
        db.query(Artifact).filter(Artifact.investigation_id == investigation.id).delete(synchronize_session=False)
        db.flush()

    evidence_by_public_id = {item.evidence_id: item for item in evidence_sources}
    db_artifacts: list[Artifact] = []
    id_map: dict[str, int] = {}
    for item in artifacts:
        evidence = evidence_by_public_id.get(str(item.get("source_evidence_id")))
        if not evidence:
            warnings.append(f"Artifact {item.get('artifact_id')} references unknown evidence and was skipped.")
            continue
        record = Artifact(
            artifact_id=item["artifact_id"],
            investigation_id=investigation.id,
            evidence_source_id=evidence.id,
            artifact_type=item.get("artifact_type") or "record",
            timestamp=item.get("timestamp"),
            original_timestamp=item.get("original_timestamp"),
            timezone=item.get("timezone") or "UTC",
            process_name=item.get("process_name"),
            pid=item.get("pid"),
            ppid=item.get("ppid"),
            file_path=item.get("file_path"),
            file_hash=item.get("file_hash"),
            username=item.get("username"),
            ip_address=item.get("ip_address"),
            port=item.get("port"),
            domain=item.get("domain"),
            protocol=item.get("protocol"),
            action=item.get("action"),
            network=json_safe(item.get("network")),
            meta=json_safe(item.get("metadata")),
            confidence=float(item.get("confidence") or 0.5),
            source_analyzer=item.get("source_analyzer") or "pipeline",
            is_suspicious=bool(item.get("is_suspicious")),
            suspicion_reasons=json_safe(item.get("suspicion_reasons") or []),
            raw=json_safe(item.get("raw") or {}),
        )
        db.add(record)
        db_artifacts.append(record)
    db.flush()
    for record in db_artifacts:
        id_map[record.artifact_id] = record.id

    db_relationships: list[ArtifactRelationship] = []
    for item in relationships:
        source_id = id_map.get(item.get("source_artifact_id"))
        target_id = id_map.get(item.get("target_artifact_id"))
        if not source_id or not target_id:
            continue
        record = ArtifactRelationship(
            investigation_id=investigation.id,
            source_artifact_id=source_id,
            target_artifact_id=target_id,
            relationship_type=item.get("relationship_type") or "related",
            criteria=json_safe(item.get("criteria")),
            time_delta_seconds=item.get("time_delta_seconds"),
            confidence=float(item.get("confidence") or 0.5),
            explanation=item.get("explanation") or "",
        )
        db.add(record)
        db_relationships.append(record)
    db.flush()

    db_findings: list[DetectionFinding] = []
    for index, item in enumerate(findings, start=1):
        record = DetectionFinding(
            finding_id=f"FND-{investigation.id:04d}-{index:04d}",
            investigation_id=investigation.id,
            rule_key=item["rule_key"],
            rule_name=item["rule_name"],
            severity=item.get("severity") or "medium",
            category=item.get("category") or "general",
            artifact_ids=json_safe(item.get("artifact_ids") or []),
            explanation=item.get("explanation") or "",
            recommendation=item.get("recommendation") or "",
            confidence=float(item.get("confidence") or 0.5),
            status=item.get("status") or "open",
            notes=item.get("notes") or "",
            meta=json_safe(item.get("meta") or {}),
        )
        db.add(record)
        db_findings.append(record)
    db.flush()

    timeline_records = build_timeline(db_artifacts, db_findings)
    for event in timeline_records:
        db.add(event)
    db.flush()

    threat_record = ThreatScore(
        investigation_id=investigation.id,
        score=threat["score"],
        level=threat["level"],
        confidence=threat["confidence"],
        factors=json_safe(threat["factors"]),
        positive_evidence=json_safe(threat["positive_evidence"]),
        negative_evidence=json_safe(threat["negative_evidence"]),
        limitations=json_safe(threat["limitations"]),
        weights=json_safe(threat["weights"]),
        computed_at=utcnow(),
    )
    db.add(threat_record)

    investigation.threat_score = threat["score"]
    investigation.threat_level = threat["level"]
    if investigation.status not in ("report_generated", "closed"):
        investigation.status = "correlation_completed"
    investigation.updated_at = utcnow()
    db.flush()

    summary = _result_summary(investigation, db_artifacts, db_relationships, db_findings, evidence_sources, threat_record, timeline_records)
    summary["graph"] = graph_stats or {}
    summary["warnings"] = warnings

    hypotheses = [
        {
            "hypothesis_id": hypothesis.hypothesis_id,
            "description": hypothesis.description,
            "confidence": hypothesis.confidence,
            "status": hypothesis.status,
            "notes": hypothesis.notes,
        }
        for hypothesis in investigation.hypotheses
    ]

    recommendations = []
    seen = set()
    for finding in db_findings:
        text = finding.recommendation.strip()
        if text and text not in seen:
            seen.add(text)
            recommendations.append({"source": finding.rule_key, "text": text})
    general = [
        "Preserve original evidence and verify SHA-256 hashes before and after analysis.",
        "Corroborate every finding with at least one independent evidence source before concluding.",
        "Document limitations and alternative explanations in the final report.",
    ]
    for text in general:
        if text not in seen:
            recommendations.append({"source": "general", "text": text})

    result = {
        "schema": "forenx.result.v1",
        "generated_at": utcnow().isoformat() + "Z",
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
            for item in evidence_sources
        ],
        "artifacts": [artifact_to_dict(artifact) for artifact in db_artifacts],
        "relationships": [relationship_to_dict(relationship) for relationship in db_relationships],
        "findings": [finding_to_dict(finding) for finding in db_findings],
        "threat_score": {
            **threat,
            "id": threat_record.id,
        },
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
                "meta": json_safe(event.meta),
            }
            for event in timeline_records
        ],
        "correlation_matrix": build_correlation_matrix(db_artifacts, db_relationships, db_findings),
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
                "created_at": iso_utc(item.created_at),
            }
            for item in db.scalars(
                select(AESValidation).where(AESValidation.investigation_id == investigation.id)
            ).all()
        ],
        "hypotheses": hypotheses,
        "recommendations": recommendations,
        "limitations": threat["limitations"] + warnings,
        "warnings": warnings,
        "disclaimer": "ForenX findings are investigative aids. A threat score is not proof of compromise.",
    }
    db.commit()
    return result
