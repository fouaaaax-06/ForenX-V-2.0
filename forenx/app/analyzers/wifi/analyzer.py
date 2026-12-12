"""Wi-Fi event enrichment.

A saved profile is never treated as proof of use. Only explicit successful
connection events are recorded as connection evidence.
"""

from __future__ import annotations

from ..common import lower


EVENT_MAP = {
    "saved": "saved_profile",
    "profile": "saved_profile",
    "saved_profile": "saved_profile",
    "attempt": "connection_attempt",
    "connection_attempt": "connection_attempt",
    "connect": "connected",
    "connected": "connected",
    "success": "connected",
    "disconnect": "disconnected",
    "disconnected": "disconnected",
}


def enrich(artifact: dict) -> dict:
    meta = artifact.setdefault("metadata", {})
    event_type = EVENT_MAP.get(lower(meta.get("event_type")), "unknown")
    meta["event_type"] = event_type
    meta["proof_of_use"] = event_type == "connected"
    artifact["action"] = event_type
    artifact["artifact_type"] = "wifi_event"
    artifact["confidence"] = 0.9 if event_type == "connected" else 0.65
    meta.setdefault(
        "interpretation",
        {
            "saved_profile": "Profile is stored on the device; this does not prove the network was used.",
            "connection_attempt": "A connection attempt was recorded; outcome may be unknown.",
            "connected": "A successful connection event was recorded by the source.",
            "disconnected": "A disconnection event was recorded by the source.",
            "unknown": "Event type was not recognized by the analyzer.",
        }[event_type],
    )
    artifact["source_analyzer"] = "wifi"
    return artifact
