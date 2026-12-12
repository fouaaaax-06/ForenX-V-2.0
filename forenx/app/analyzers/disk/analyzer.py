"""Disk artifact enrichment."""

from __future__ import annotations

from pathlib import PureWindowsPath

from ..common import (
    EXECUTABLE_EXTS,
    file_kind,
    is_persistence_path,
    is_temp_path,
    lower,
)


def classify_file(path: str | None, mime_type: str | None = None) -> str:
    kind = file_kind(path, mime_type)
    if is_persistence_path(path):
        return "persistence"
    if is_temp_path(path) and kind in ("executable", "archive", "document"):
        return "temp_file"
    if kind == "executable":
        return "executable"
    return kind


def enrich(artifact: dict) -> dict:
    path = artifact.get("file_path")
    meta = artifact.setdefault("metadata", {})
    kind = classify_file(path, meta.get("mime_type"))
    if artifact.get("artifact_type") in ("file", "disk_file", "recent_file"):
        artifact["artifact_type"] = kind if kind != "file" else artifact["artifact_type"]
    reasons: list[str] = list(meta.get("suspicion_reasons", []))

    if kind == "executable" and is_temp_path(path):
        reasons.append("Executable stored in a temporary or download location")
    if kind == "persistence":
        reasons.append("File located in a known persistence location")
    name = lower(PureWindowsPath(path or "").name)
    if name.count(".") >= 2 and any(f".{ext.lstrip('.')}" in name for ext in EXECUTABLE_EXTS):
        reasons.append("Filename uses a double extension")

    meta["suspicion_reasons"] = sorted(set(reasons))
    artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.75)
    artifact["source_analyzer"] = "disk"
    return artifact
