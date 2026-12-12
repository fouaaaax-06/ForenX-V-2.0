"""Pipeline stage 3 — artifact extraction and analyzer dispatch."""

from __future__ import annotations

from ..analyzers.browser import analyzer as browser_analyzer
from ..analyzers.disk import analyzer as disk_analyzer
from ..analyzers.firewall import analyzer as firewall_analyzer
from ..analyzers.memory import analyzer as memory_analyzer
from ..analyzers.wifi import analyzer as wifi_analyzer
from ..analyzers.common import is_persistence_path, is_temp_path, lower
from ..utils.jsonutil import mask_mapping

MAX_ARTIFACTS = 25_000


def _dispatch(artifact: dict) -> None:
    category = lower(artifact.get("_source_category"))
    artifact_type = lower(artifact.get("artifact_type"))
    meta = artifact.setdefault("metadata", {})
    reasons = list(meta.get("suspicion_reasons") or [])

    if category == "disk" or artifact_type in ("file", "disk_file", "recent_file", "persistence"):
        disk_analyzer.enrich(artifact)
    elif category == "memory" or artifact_type in ("process", "module", "handle", "network_connection"):
        memory_analyzer.enrich(artifact)
    elif category == "browser" or artifact_type.startswith("browser_"):
        browser_analyzer.enrich(artifact)
    elif category == "wifi" or artifact_type == "wifi_event":
        wifi_analyzer.enrich(artifact)
    elif category == "firewall" or artifact_type == "firewall_event":
        firewall_analyzer.enrich(artifact)
    elif category == "router" or artifact_type == "router_config_change":
        path = artifact.get("file_path") or ""
        if is_persistence_path(path):
            reasons.append("Persistence-related configuration directive")
        artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.8)
        artifact["source_analyzer"] = "router"
    elif category == "aes" or artifact_type == "aes_validation":
        validation = meta.get("validation") or {}
        meta["lab_validation_valid"] = bool(validation.get("valid"))
        artifact["source_analyzer"] = "aes"
        artifact["confidence"] = 1.0 if validation.get("valid") else 0.3

    if artifact_type in ("process", "executable", "file") and is_temp_path(artifact.get("file_path")):
        if "Executable stored in a temporary or download location" not in reasons:
            reasons.append("Artifact is located in a temporary or download location")
    if is_persistence_path(artifact.get("file_path")):
        reasons.append("Artifact is located in a known persistence location")

    meta = artifact.setdefault("metadata", {})
    merged = sorted(set([str(r) for r in reasons] + [str(r) for r in (meta.get("suspicion_reasons") or [])]))
    meta["suspicion_reasons"] = merged
    artifact["metadata"] = mask_mapping(meta)
    artifact["suspicion_reasons"] = merged
    artifact["is_suspicious"] = bool(merged) and artifact.get("artifact_type") != "aes_validation"


def extract_artifacts(artifacts: list[dict]) -> tuple[list[dict], list[str]]:
    if len(artifacts) > MAX_ARTIFACTS:
        raise ValueError(f"Artifact count exceeds the safety limit of {MAX_ARTIFACTS}")
    warnings: list[str] = []
    for artifact in artifacts:
        try:
            _dispatch(artifact)
        except Exception as exc:  # one malformed artifact must not abort the case
            warnings.append(
                f"Artifact {artifact.get('artifact_type')} could not be fully enriched: {type(exc).__name__}"
            )
    return artifacts, warnings
