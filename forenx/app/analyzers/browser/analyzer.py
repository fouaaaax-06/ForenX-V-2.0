"""Browser artifact enrichment. Secrets are never displayed or stored."""

from __future__ import annotations

from ..common import EXECUTABLE_EXTS, extract_domain, lower
from ...utils.jsonutil import mask_mapping


def enrich(artifact: dict) -> dict:
    meta = artifact.setdefault("metadata", {})
    artifact_type = artifact.get("artifact_type")
    reasons: list[str] = list(meta.get("suspicion_reasons", []))

    url = meta.get("url") or artifact.get("file_path")
    domain = artifact.get("domain") or extract_domain(url)
    if domain:
        artifact["domain"] = domain

    if artifact_type == "browser_download":
        filename = lower(meta.get("filename") or artifact.get("file_path"))
        suffix = "." + filename.rsplit(".", 1)[-1] if "." in filename else ""
        if suffix in EXECUTABLE_EXTS:
            reasons.append("Browser downloaded an executable file")
        if meta.get("total_bytes") and int(meta["total_bytes"]) > 10 * 1024 * 1024:
            reasons.append("Download exceeds 10 MB")
        artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.8)

    if artifact_type == "browser_login":
        if meta.get("has_password") or meta.get("has_saved_password"):
            reasons.append("Browser profile stores a saved credential for this origin (value masked)")
        artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.7)

    # Never retain plaintext secrets coming from imported browser exports.
    artifact["metadata"] = mask_mapping(meta)
    artifact["metadata"]["suspicion_reasons"] = sorted(set(reasons))
    artifact["source_analyzer"] = "browser"
    return artifact
