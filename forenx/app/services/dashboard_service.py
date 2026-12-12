"""Dashboard aggregation from real database data."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    Artifact,
    AuditLog,
    DetectionFinding,
    EvidenceSource,
    Hypothesis,
    Investigation,
    ThreatScore,
    TimelineEvent,
    User,
)
from ..utils.jsonutil import json_safe
from ..utils.timeutils import iso_utc, utcnow


def dashboard_overview(db: Session, user: User) -> dict:
    investigations = db.scalars(select(Investigation)).all()
    evidence = db.scalars(select(EvidenceSource)).all()
    artifacts = db.scalars(select(Artifact)).all()
    findings = db.scalars(select(DetectionFinding)).all()
    hypotheses = db.scalars(select(Hypothesis)).all()
    scores = db.scalars(select(ThreatScore)).all()

    total_cases = len(investigations)
    active_cases = sum(1 for item in investigations if item.status != "closed" and not item.archived)
    closed_cases = sum(1 for item in investigations if item.status == "closed")
    high_risk_cases = sum(
        1 for item in investigations
        if (item.threat_level in ("high", "critical")) or item.severity in ("high", "critical")
    )
    verified = sum(1 for item in evidence if item.hash_status == "verified")
    unverified = sum(1 for item in evidence if item.hash_status in ("unverified", "mismatch"))

    artifacts_by_category = Counter(
        (artifact.evidence_source.source_category if artifact.evidence_source else "unknown")
        for artifact in artifacts
    )
    findings_by_severity = Counter(finding.severity for finding in findings)
    evidence_by_category = Counter(item.source_category for item in evidence)

    today = utcnow().date()
    activity_days = []
    activity_counts = []
    for offset in range(13, -1, -1):
        day = today - timedelta(days=offset)
        activity_days.append(day.isoformat())
        activity_counts.append(
            sum(1 for artifact in artifacts if artifact.timestamp and artifact.timestamp.date() == day)
        )

    buckets = [0, 0, 0, 0, 0]
    for score in scores:
        if score.score < 20:
            buckets[0] += 1
        elif score.score < 40:
            buckets[1] += 1
        elif score.score < 60:
            buckets[2] += 1
        elif score.score < 80:
            buckets[3] += 1
        else:
            buckets[4] += 1

    recent_cases = sorted(investigations, key=lambda item: item.updated_at or item.created_at, reverse=True)[:6]
    recent_activity = db.scalars(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(12)).all()

    return {
        "stats": {
            "total_investigations": total_cases,
            "active_investigations": active_cases,
            "closed_investigations": closed_cases,
            "high_risk_investigations": high_risk_cases,
            "total_evidence": len(evidence),
            "verified_evidence": verified,
            "unverified_evidence": unverified,
            "total_artifacts": len(artifacts),
            "total_findings": len(findings),
            "open_findings": sum(1 for finding in findings if finding.status == "open"),
            "high_risk_findings": sum(1 for finding in findings if finding.severity in ("high", "critical")),
            "total_hypotheses": len(hypotheses),
            "synthetic_evidence": sum(1 for item in evidence if (item.meta or {}).get("synthetic")),
        },
        "charts": {
            "artifacts_by_category": [{"label": k, "value": v} for k, v in artifacts_by_category.most_common()],
            "findings_by_severity": [
                {"label": severity, "value": findings_by_severity.get(severity, 0)}
                for severity in ("critical", "high", "medium", "low", "informational")
            ],
            "evidence_by_category": [{"label": k, "value": v} for k, v in evidence_by_category.most_common()],
            "activity": {"labels": activity_days, "values": activity_counts},
            "threat_distribution": {
                "labels": ["0–19 Informational", "20–39 Low", "40–59 Medium", "60–79 High", "80–100 Critical"],
                "values": buckets,
            },
        },
        "recent_investigations": [
            {
                "case_id": item.case_id,
                "name": item.name,
                "status": item.status,
                "severity": item.severity,
                "threat_score": item.threat_score,
                "threat_level": item.threat_level,
                "updated_at": iso_utc(item.updated_at),
                "evidence_count": len(item.evidence_sources),
                "investigator": item.investigator.full_name if item.investigator else None,
            }
            for item in recent_cases
        ],
        "recent_activity": [
            {
                "id": log.id,
                "username": log.username,
                "action": log.action,
                "target_type": log.target_type,
                "target_id": log.target_id,
                "timestamp": iso_utc(log.timestamp),
                "details": json_safe(log.details) if log.details else {},
            }
            for log in recent_activity
        ],
        "user": {"username": user.username, "role": user.role, "full_name": user.full_name},
    }
