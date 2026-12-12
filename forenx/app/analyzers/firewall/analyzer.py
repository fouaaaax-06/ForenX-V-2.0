"""Firewall log enrichment."""

from __future__ import annotations

from ..common import is_public_ip, lower


def enrich(artifact: dict) -> dict:
    meta = artifact.setdefault("metadata", {})
    reasons: list[str] = list(meta.get("suspicion_reasons", []))
    destination = artifact.get("ip_address") or meta.get("dst_ip")
    meta["external_destination"] = is_public_ip(destination)
    try:
        bytes_out = int(meta.get("bytes_out") or 0)
    except (TypeError, ValueError):
        bytes_out = 0
    meta["bytes_out"] = bytes_out
    if meta["external_destination"] and bytes_out >= 5 * 1024 * 1024:
        reasons.append("Large outbound transfer to a public address (>= 5 MB)")
    if lower(meta.get("action")) in ("deny", "drop", "blocked") and meta["external_destination"]:
        reasons.append("Inbound/outbound attempt blocked toward a public address")
    meta["suspicion_reasons"] = sorted(set(reasons))
    artifact["confidence"] = max(artifact.get("confidence", 0.5), 0.7)
    artifact["source_analyzer"] = "firewall"
    return artifact
