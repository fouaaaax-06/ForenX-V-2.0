"""Pipeline stage 6 — explainable threat scoring.

The score is a weighted, auditable aggregation of evidence. It is never proof
of compromise and always ships with factors, limitations and confidence.
"""

from __future__ import annotations

import json
from typing import Any

from ..config import get_settings
from ..utils.timeutils import utcnow

settings = get_settings()

DEFAULT_WEIGHTS: dict[str, float] = {
    "artifact_suspicion": 0.18,
    "rule_severity": 0.32,
    "source_diversity": 0.15,
    "temporal_correlation": 0.12,
    "network_evidence": 0.10,
    "evidence_integrity": 0.08,
    "uncertainty_penalty": 0.05,
}

SEVERITY_POINTS = {
    "informational": 0.10,
    "low": 0.30,
    "medium": 0.55,
    "high": 0.80,
    "critical": 1.00,
}

FACTOR_LABELS = {
    "artifact_suspicion": "Artifact suspiciousness",
    "rule_severity": "Detection rule severity",
    "source_diversity": "Independent evidence sources",
    "temporal_correlation": "Temporal correlation strength",
    "network_evidence": "Network evidence",
    "evidence_integrity": "Evidence integrity",
    "uncertainty_penalty": "Uncertainty and missing data (penalty)",
}


def load_weights() -> dict[str, float]:
    path = settings.scoring_config_path
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            weights = {**DEFAULT_WEIGHTS, **{k: float(v) for k, v in data.items() if k in DEFAULT_WEIGHTS}}
            return weights
        except (json.JSONDecodeError, ValueError, OSError):
            pass
    return dict(DEFAULT_WEIGHTS)


def save_weights(weights: dict[str, float]) -> dict[str, float]:
    merged = {**DEFAULT_WEIGHTS, **{k: float(v) for k, v in weights.items() if k in DEFAULT_WEIGHTS}}
    settings.scoring_config_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def level_for_score(score: float) -> str:
    if score < 20:
        return "informational"
    if score < 40:
        return "low"
    if score < 60:
        return "medium"
    if score < 80:
        return "high"
    return "critical"


def _meta(evidence) -> dict:
    value = getattr(evidence, "meta", None)
    return value if isinstance(value, dict) else {}


def compute_threat_score(
    artifacts: list[dict],
    relationships: list[dict],
    findings: list[dict],
    evidence_sources: list[Any],
    weights: dict[str, float] | None = None,
) -> dict:
    weights = weights or load_weights()
    active_findings = [finding for finding in findings if finding.get("status") != "false_positive"]
    false_positives = [finding for finding in findings if finding.get("status") == "false_positive"]

    # 1. Artifact suspicion
    suspicious = [artifact for artifact in artifacts if artifact.get("is_suspicious")]
    avg_conf = (
        sum(float(artifact.get("confidence") or 0.5) for artifact in suspicious) / len(suspicious)
        if suspicious else 0.0
    )
    artifact_raw = min(1.0, (len(suspicious) / 5.0) * 0.7 + avg_conf * 0.3) if suspicious else 0.0

    # 2. Rule severity (diminishing returns)
    product = 1.0
    for finding in active_findings:
        product *= 1.0 - SEVERITY_POINTS.get(finding.get("severity"), 0.3) * 0.45
    rule_raw = min(1.0, 1.0 - product) if active_findings else 0.0

    # 3. Source diversity among findings
    evidence_by_id = {str(item.evidence_id): item for item in evidence_sources}
    finding_sources = set()
    for finding in active_findings:
        for artifact_id in finding.get("artifact_ids") or []:
            artifact = next((a for a in artifacts if a.get("artifact_id") == artifact_id), None)
            if artifact:
                finding_sources.add(str(artifact.get("source_evidence_id")))
    diversity_raw = min(1.0, len(finding_sources) / 4.0) if finding_sources else 0.0

    # 4. Temporal correlation
    strong_links = [rel for rel in relationships if float(rel.get("confidence") or 0) >= 0.6]
    link_avg = (
        sum(float(rel.get("confidence") or 0) for rel in strong_links) / len(strong_links)
        if strong_links else 0.0
    )
    temporal_raw = min(1.0, (len(strong_links) / 10.0) * 0.6 + link_avg * 0.4) if strong_links else 0.0

    # 5. Network evidence tied to findings
    network_types = {"network_connection", "firewall_event"}
    network_artifacts = [a for a in artifacts if a.get("artifact_type") in network_types]
    external = [
        a for a in network_artifacts
        if (a.get("metadata") or {}).get("external")
        or (a.get("metadata") or {}).get("external_destination")
    ]
    network_raw = min(1.0, len(external) / 3.0) if external else 0.0

    # 6. Evidence integrity
    total_evidence = len(evidence_sources)
    verified = sum(1 for item in evidence_sources if item.hash_status == "verified")
    mismatched = [item for item in evidence_sources if item.hash_status == "mismatch"]
    integrity_raw = (verified / total_evidence) if total_evidence else 0.0

    # 7. Uncertainty penalty
    missing_timestamps = sum(1 for a in artifacts if a.get("timestamp") is None)
    assumed_tz = sum(1 for a in artifacts if (a.get("metadata") or {}).get("timezone_assumed"))
    low_conf_findings = sum(1 for f in active_findings if float(f.get("confidence") or 0) < 0.5)
    uncertainty_parts = [
        (missing_timestamps / len(artifacts)) if artifacts else 0.0,
        (assumed_tz / len(artifacts)) if artifacts else 0.0,
        (low_conf_findings / len(active_findings)) if active_findings else 0.0,
        (1.0 - integrity_raw) if total_evidence else 0.0,
        1.0 if not active_findings else 0.0,
    ]
    uncertainty_raw = sum(uncertainty_parts) / len(uncertainty_parts)

    raw_components = {
        "artifact_suspicion": artifact_raw,
        "rule_severity": rule_raw,
        "source_diversity": diversity_raw,
        "temporal_correlation": temporal_raw,
        "network_evidence": network_raw,
        "evidence_integrity": integrity_raw,
    }
    positive = sum(weights.get(key, 0.0) * value for key, value in raw_components.items())
    penalty = weights.get("uncertainty_penalty", 0.0) * uncertainty_raw
    score = round(max(0.0, min(100.0, (positive - penalty) * 100.0)), 1)

    factors = []
    explanations = {
        "artifact_suspicion": f"{len(suspicious)} of {len(artifacts)} artifacts carry suspicion indicators.",
        "rule_severity": f"{len(active_findings)} active detection finding(s) contribute severity weight.",
        "source_diversity": f"Findings reference {len(finding_sources)} independent evidence source(s).",
        "temporal_correlation": f"{len(strong_links)} relationship(s) have confidence >= 0.60.",
        "network_evidence": f"{len(external)} external network artifact(s) were observed.",
        "evidence_integrity": f"{verified}/{total_evidence} evidence source(s) have verified SHA-256 hashes.",
        "uncertainty_penalty": "Missing timestamps, assumed timezones, low-confidence findings or unverified evidence reduce the score.",
    }
    for key, raw in raw_components.items():
        contribution = weights.get(key, 0.0) * raw * 100.0
        factors.append({
            "key": key,
            "label": FACTOR_LABELS[key],
            "weight": round(weights.get(key, 0.0), 3),
            "raw": round(raw, 4),
            "contribution": round(contribution, 2),
            "explanation": explanations[key],
        })
    factors.append({
        "key": "uncertainty_penalty",
        "label": FACTOR_LABELS["uncertainty_penalty"],
        "weight": round(weights.get("uncertainty_penalty", 0.0), 3),
        "raw": round(uncertainty_raw, 4),
        "contribution": round(-penalty * 100.0, 2),
        "explanation": explanations["uncertainty_penalty"],
    })

    limitations: list[str] = [
        "The threat score is an investigative prioritisation aid, not proof of compromise.",
        "Scores depend on the completeness and quality of imported evidence.",
    ]
    synthetic = [item for item in evidence_sources if _meta(item).get("synthetic")]
    if synthetic:
        limitations.append(
            f"{len(synthetic)} evidence source(s) are labelled synthetic laboratory data; findings must not be presented as real incidents."
        )
    if mismatched:
        limitations.append(
            f"{len(mismatched)} evidence source(s) failed SHA-256 verification; their contents are treated as untrusted."
        )
    if assumed_tz:
        limitations.append(f"{assumed_tz} timestamp(s) required a timezone assumption; temporal ordering may be affected.")
    if missing_timestamps:
        limitations.append(f"{missing_timestamps} artifact(s) lack a parseable timestamp.")
    if total_evidence < 2:
        limitations.append("Only one evidence source was available; cross-source correlation is limited.")
    categories = {(item.source_category or "") for item in evidence_sources}
    if "memory" not in categories:
        limitations.append("No memory evidence was imported; process attribution may be incomplete.")
    if "network" not in categories and "firewall" not in categories:
        limitations.append("No network/firewall evidence was imported; network conclusions are limited.")
    if not active_findings:
        limitations.append("No detection rule produced a finding for the current evidence.")

    positive_evidence = [
        {
            "type": "finding",
            "severity": finding.get("severity"),
            "text": f"{finding.get('rule_name')}: {finding.get('explanation')}",
        }
        for finding in active_findings[:10]
    ]
    negative_evidence = [
        {"type": "false_positive", "text": f"{finding.get('rule_name')} was marked as a false positive."}
        for finding in false_positives
    ]
    if mismatched:
        negative_evidence.append({"type": "integrity", "text": "One or more evidence hashes failed verification."})
    if assumed_tz:
        negative_evidence.append({"type": "time", "text": "Timezone assumptions were required for some timestamps."})

    confidence_parts = [
        integrity_raw,
        (sum(float(f.get("confidence") or 0) for f in active_findings) / len(active_findings)) if active_findings else 0.2,
        (1.0 - uncertainty_raw),
    ]
    confidence = round(sum(confidence_parts) / len(confidence_parts), 3)

    return {
        "score": score,
        "level": level_for_score(score),
        "confidence": confidence,
        "factors": factors,
        "positive_evidence": positive_evidence,
        "negative_evidence": negative_evidence,
        "limitations": limitations,
        "weights": {key: round(value, 3) for key, value in weights.items()},
        "computed_at": utcnow().isoformat() + "Z",
        "is_proof_of_compromise": False,
    }
