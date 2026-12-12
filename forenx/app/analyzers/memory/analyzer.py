"""Memory artifact enrichment (processes, modules, handles, connections)."""

from __future__ import annotations

from ..common import (
    SUSPICIOUS_PROCESS_NAMES,
    basename,
    has_suspicious_command,
    is_public_ip,
    is_temp_path,
    lower,
)


def enrich(artifact: dict) -> dict:
    meta = artifact.setdefault("metadata", {})
    artifact_type = artifact.get("artifact_type")
    reasons: list[str] = list(meta.get("suspicion_reasons", []))

    if artifact_type == "process":
        name = lower(artifact.get("process_name") or basename(artifact.get("file_path")))
        command = lower(meta.get("command_line"))
        if name in SUSPICIOUS_PROCESS_NAMES:
            reasons.append("Process name is associated with credential-access or lateral-movement tooling")
        if is_temp_path(artifact.get("file_path")):
            reasons.append("Process image resides in a temporary or download directory")
        if has_suspicious_command(command):
            reasons.append("Command line contains obfuscation or download primitives")
        if meta.get("is_hidden") or meta.get("hidden"):
            reasons.append("Process reported as hidden by the memory source")
        if meta.get("privilege") and lower(meta.get("privilege")) in ("system", "root"):
            reasons.append("Process runs with elevated privileges")
        if not artifact.get("file_path"):
            reasons.append("Process image path is unavailable in the memory source")
        artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.7)

    elif artifact_type == "network_connection":
        ip = artifact.get("ip_address")
        meta["external"] = is_public_ip(ip)
        if meta["external"]:
            reasons.append("Connection endpoint is a public (non-private) IP address")
        if artifact.get("port") in (4444, 4445, 1337, 31337, 8080, 8443) and meta["external"]:
            reasons.append("Connection uses a port frequently associated with remote-control tooling")

    elif artifact_type == "module":
        path = lower(artifact.get("file_path"))
        if path and (is_temp_path(path) or path.endswith(".dll") and "\\temp\\" in path):
            reasons.append("Module loaded from a temporary directory")
        artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.7)

    meta["suspicion_reasons"] = sorted(set(reasons))
    artifact["source_analyzer"] = "memory"
    return artifact
