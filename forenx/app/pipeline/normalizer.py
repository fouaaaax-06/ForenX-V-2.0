"""Pipeline stage 2 — normalization into the common artifact schema.

Original values are retained (``original_timestamp``, ``raw`` and metadata
fields); normalized values are stored separately. Secret-looking fields are
masked in the persisted representation.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..analyzers.common import basename
from ..utils.jsonutil import mask_mapping
from ..utils.timeutils import iso_utc, parse_timestamp

_ARTIFACT_TYPE_ALIASES = {
    "processes": "process",
    "process_record": "process",
    "network": "network_connection",
    "connection": "network_connection",
    "netconn": "network_connection",
    "dll": "module",
    "file_record": "file",
    "diskfile": "file",
    "browserhistory": "browser_history",
    "download": "browser_download",
    "wifi": "wifi_event",
    "router_change": "router_config_change",
    "firewall": "firewall_event",
    "aes": "aes_validation",
}

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def _clean_path(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip('"').strip("'")
    if not text:
        return None
    text = text.replace("/", "\\") if re.match(r"^[A-Za-z]:[\\/]", text) else text
    return re.sub(r"\\{2,}", r"\\", text)


def _normalize_ip(value: Any) -> tuple[str | None, str | None]:
    if value is None or value == "":
        return None, None
    text = str(value).strip().strip("[]")
    try:
        return str(ipaddress.ip_address(text)), None
    except ValueError:
        return None, str(value)[:100]


def _normalize_domain(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower().rstrip(".")
    if not text:
        return None
    return text if _DOMAIN_RE.match(text) else None


def normalize_artifact(
    raw: dict,
    *,
    case_id: str,
    evidence_id: str,
    default_timezone: str = "UTC",
    sequence: int = 0,
) -> dict:
    metadata = mask_mapping(dict(raw.get("metadata") or {}))
    artifact_type = str(raw.get("artifact_type") or "record").strip().lower()
    artifact_type = _ARTIFACT_TYPE_ALIASES.get(artifact_type, artifact_type)

    tz = str(raw.get("timezone") or default_timezone or "UTC")
    original_ts = raw.get("original_timestamp") or raw.get("timestamp")
    parsed, original_text, tz_used, assumed = parse_timestamp(raw.get("timestamp"), tz)
    if parsed is None and original_ts not in (None, ""):
        parsed, original_text, tz_used, assumed = parse_timestamp(original_ts, tz)

    if parsed is None and original_ts not in (None, ""):
        metadata["unparsed_timestamp"] = str(original_ts)[:120]
    if assumed:
        metadata["timezone_assumed"] = True

    file_path = _clean_path(raw.get("file_path"))
    original_path = raw.get("file_path")
    if file_path and original_path and str(original_path) != file_path:
        metadata.setdefault("original_file_path", str(original_path))

    process_name = raw.get("process_name")
    if process_name:
        process_name = basename(str(process_name)) or str(process_name)
        if str(raw.get("process_name")) != process_name:
            metadata.setdefault("original_process_name", str(raw.get("process_name")))

    ip, unparsed_ip = _normalize_ip(raw.get("ip_address"))
    if unparsed_ip:
        metadata.setdefault("unparsed_ip", unparsed_ip)

    network = dict(raw.get("network") or {}) if isinstance(raw.get("network"), dict) else {}
    network = mask_mapping(network)
    if ip and not network.get("remote_ip"):
        network["remote_ip"] = ip
    if raw.get("port") and not network.get("remote_port"):
        network["remote_port"] = raw.get("port")

    port = raw.get("port")
    try:
        port = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        metadata.setdefault("unparsed_port", str(port))
        port = None

    try:
        pid = int(raw.get("pid")) if raw.get("pid") not in (None, "") else None
    except (TypeError, ValueError):
        pid = None
    try:
        ppid = int(raw.get("ppid")) if raw.get("ppid") not in (None, "") else None
    except (TypeError, ValueError):
        ppid = None

    confidence = raw.get("confidence", 0.5)
    try:
        confidence = max(0.0, min(1.0, float(confidence)))
    except (TypeError, ValueError):
        confidence = 0.5

    reasons = metadata.get("suspicion_reasons") or []
    if isinstance(reasons, str):
        reasons = [reasons]
    reasons = [str(reason) for reason in reasons if reason]

    raw_sanitized = mask_mapping(raw.get("raw")) if isinstance(raw.get("raw"), dict) else {}

    return {
        "artifact_id": None,
        "case_id": case_id,
        "source_evidence_id": evidence_id,
        "artifact_type": artifact_type,
        "timestamp": parsed,
        "original_timestamp": str(original_text)[:120] if original_text else None,
        "timezone": tz_used,
        "process_name": process_name,
        "pid": pid,
        "ppid": ppid,
        "file_path": file_path,
        "file_hash": (str(raw.get("file_hash")).strip().lower() or None) if raw.get("file_hash") else None,
        "username": str(raw.get("username")) if raw.get("username") else None,
        "ip_address": ip,
        "port": port,
        "domain": _normalize_domain(raw.get("domain")),
        "protocol": str(raw.get("protocol")).upper() if raw.get("protocol") else None,
        "action": str(raw.get("action")) if raw.get("action") else None,
        "network": network or None,
        "metadata": metadata,
        "confidence": confidence,
        "source_analyzer": str(raw.get("source_analyzer") or raw.get("_source_category") or "pipeline"),
        "is_suspicious": bool(reasons),
        "suspicion_reasons": sorted(set(reasons)),
        "raw": raw_sanitized,
        "_source_category": raw.get("_source_category") or raw.get("source_analyzer") or "generic",
        "_origin": raw.get("_origin"),
        "_schema": raw.get("_schema"),
        "_seq": sequence,
    }


def normalize_batch(
    raw_artifacts: list[dict],
    *,
    case_id: str,
    evidence_id: str,
    default_timezone: str = "UTC",
) -> list[dict]:
    normalized: list[dict] = []
    for index, raw in enumerate(raw_artifacts):
        artifact = normalize_artifact(
            raw,
            case_id=case_id,
            evidence_id=evidence_id,
            default_timezone=default_timezone,
            sequence=index,
        )
        normalized.append(artifact)
    return normalized


def artifact_time_label(artifact: dict) -> str:
    return iso_utc(artifact.get("timestamp")) or "unknown"
