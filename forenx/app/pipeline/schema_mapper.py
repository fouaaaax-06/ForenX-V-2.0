"""Pipeline stage 2 — schema mapping.

Each adapter converts a supported source format into a list of raw artifact
dictionaries. Original fields are preserved in ``raw``; mapping never invents
evidence.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from ..analyzers.aes.validator import validate_candidate
from ..analyzers.common import extract_domain
from ..analyzers.router.analyzer import build_change_artifacts
from ..utils.jsonutil import mask_mapping
from .input_loader import LoadedDocument

Adapter = Callable[[dict, str], tuple[list[dict], list[str]]]

_TIMESTAMP_KEYS = (
    "timestamp", "time", "datetime", "date", "event_time", "eventtime", "visit_time",
    "last_visit_time", "start_time", "create_time", "created", "modified", "accessed",
    "connection_time", "disconnection_time", "last_connected", "first_seen",
)


def _first(row: dict, *keys: str, default=None):
    lowered = {str(k).lower().replace(" ", "_"): v for k, v in row.items()}
    for key in keys:
        if key in row and row[key] not in (None, ""):
            return row[key]
        if key.lower() in lowered and lowered[key.lower()] not in (None, ""):
            return lowered[key.lower()]
    return default


def _int(value) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _timestamp(row: dict, *keys: str):
    return _first(row, *(keys or _TIMESTAMP_KEYS))


def _base(artifact_type: str, row: dict, **fields) -> dict:
    artifact = {
        "artifact_type": artifact_type,
        "timestamp": fields.pop("timestamp", None),
        "original_timestamp": fields.pop("original_timestamp", None),
        "timezone": fields.pop("timezone", None),
        "process_name": fields.pop("process_name", None),
        "pid": fields.pop("pid", None),
        "ppid": fields.pop("ppid", None),
        "file_path": fields.pop("file_path", None),
        "file_hash": fields.pop("file_hash", None),
        "username": fields.pop("username", None),
        "ip_address": fields.pop("ip_address", None),
        "port": fields.pop("port", None),
        "domain": fields.pop("domain", None),
        "protocol": fields.pop("protocol", None),
        "action": fields.pop("action", None),
        "network": fields.pop("network", None),
        "metadata": fields.pop("metadata", {}) or {},
        "confidence": fields.pop("confidence", 0.5),
        "source_analyzer": fields.pop("source_analyzer", None),
        "raw": row,
    }
    artifact["metadata"] = {**artifact["metadata"], **{k: v for k, v in fields.items() if v is not None}}
    return artifact


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------

def map_forenx(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts = []
    for item in document.get("artifacts") or []:
        metadata = dict(item.get("metadata") or item.get("meta") or {})
        known = {
            "artifact_type", "timestamp", "original_timestamp", "timezone", "process_name",
            "pid", "ppid", "file_path", "file_hash", "username", "ip_address", "port",
            "domain", "protocol", "action", "network", "metadata", "meta", "confidence",
            "source_analyzer", "evidence_id", "case_id",
        }
        for key, value in item.items():
            if key not in known and value not in (None, ""):
                metadata.setdefault(key, value)
        artifact = _base(
            str(item.get("artifact_type") or item.get("type") or "record").lower(),
            item,
            timestamp=item.get("timestamp") or item.get("time"),
            original_timestamp=item.get("original_timestamp"),
            timezone=item.get("timezone") or document.get("timezone") or default_tz,
            process_name=item.get("process_name"),
            pid=_int(item.get("pid")),
            ppid=_int(item.get("ppid")),
            file_path=item.get("file_path"),
            file_hash=item.get("file_hash") or item.get("hash"),
            username=item.get("username") or item.get("user"),
            ip_address=item.get("ip_address") or item.get("ip"),
            port=_int(item.get("port")),
            domain=item.get("domain"),
            protocol=item.get("protocol"),
            action=item.get("action"),
            network=item.get("network"),
            metadata=metadata,
            confidence=float(item.get("confidence") or 0.5),
            source_analyzer=item.get("source_analyzer") or document.get("source") or "canonical",
        )
        artifacts.append(artifact)
    return artifacts, []


def map_volatility(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    warnings: list[str] = []
    processes = list(document.get("processes") or [])
    connections = list(document.get("connections") or [])
    dlls = list(document.get("dlls") or [])
    handles = list(document.get("handles") or [])

    plugins = document.get("plugins")
    if isinstance(plugins, dict):
        for name, payload in plugins.items():
            rows = payload.get("rows") if isinstance(payload, dict) else payload
            if not isinstance(rows, list):
                continue
            lname = name.lower()
            if any(token in lname for token in ("pslist", "pstree", "psscan")):
                processes.extend(rows)
            elif any(token in lname for token in ("netscan", "netstat", "connections")):
                connections.extend(rows)
            elif "dll" in lname or "module" in lname:
                dlls.extend(rows)
            elif "handle" in lname:
                handles.extend(rows)

    for row in processes:
        command = _first(row, "CommandLine", "command_line", "cmd", "args")
        path = _first(row, "Path", "ImagePath", "ExecutablePath", "file_path")
        name = _first(row, "ImageFileName", "Process", "Name", "process_name")
        if not name and path:
            name = str(path).replace("\\", "/").split("/")[-1]
        artifacts.append(
            _base(
                "process", row,
                timestamp=_timestamp(row, "CreateTime", "Create Time", "create_time", "timestamp"),
                timezone=document.get("timezone") or default_tz,
                process_name=name,
                pid=_int(_first(row, "PID", "Pid", "pid")),
                ppid=_int(_first(row, "PPID", "Ppid", "ppid")),
                file_path=path,
                username=_first(row, "UserName", "User", "Owner", "user"),
                metadata={
                    "command_line": command,
                    "session_id": _first(row, "SessionId", "Session", "session_id"),
                    "wow64": _first(row, "Wow64", "wow64"),
                    "threads": _first(row, "Threads", "threads"),
                    "privilege": _first(row, "Privilege", "privilege"),
                    "source_plugin": "volatility3",
                },
                confidence=0.8,
                source_analyzer="memory",
            )
        )

    for row in connections:
        remote = str(_first(row, "RemoteAddress", "remote_address", "ForeignAddr", "dst_ip") or "")
        local = str(_first(row, "LocalAddress", "local_address", "LocalAddr", "src_ip") or "")
        remote_ip, remote_port = _split_endpoint(remote, _int(_first(row, "RemotePort", "remote_port", "ForeignPort")))
        local_ip, local_port = _split_endpoint(local, _int(_first(row, "LocalPort", "local_port")))
        pid = _int(_first(row, "PID", "Pid", "pid", "Owner"))
        proc = _first(row, "Process", "ImageFileName", "process_name", "Owner")
        state = _first(row, "State", "state")
        protocol = _first(row, "Proto", "Protocol", "proto")
        artifacts.append(
            _base(
                "network_connection", row,
                timestamp=_timestamp(row, "Time", "timestamp", "Created", "create_time"),
                timezone=document.get("timezone") or default_tz,
                process_name=proc,
                pid=pid,
                ip_address=remote_ip,
                port=remote_port,
                protocol=protocol,
                action=state,
                network={
                    "local_ip": local_ip, "local_port": local_port,
                    "remote_ip": remote_ip, "remote_port": remote_port,
                    "state": state, "direction": "outbound" if remote_ip else "unknown",
                },
                metadata={"source_plugin": "volatility3", "raw_state": state},
                confidence=0.8,
                source_analyzer="memory",
            )
        )

    for row in dlls:
        artifacts.append(
            _base(
                "module", row,
                timestamp=_timestamp(row, "LoadTime", "timestamp"),
                process_name=_first(row, "Process", "ImageFileName", "process_name"),
                pid=_int(_first(row, "PID", "Pid", "pid")),
                file_path=_first(row, "Path", "BaseDllName", "Name", "path"),
                file_hash=_first(row, "SHA256", "sha256", "Hash"),
                metadata={"base": _first(row, "Base", "BaseAddress"), "size": _first(row, "Size")},
                confidence=0.7,
                source_analyzer="memory",
            )
        )

    for row in handles:
        artifacts.append(
            _base(
                "handle", row,
                timestamp=_timestamp(row, "timestamp"),
                process_name=_first(row, "Process", "process_name"),
                pid=_int(_first(row, "PID", "Pid", "pid")),
                file_path=_first(row, "Name", "name") if str(_first(row, "Type", "type", default="")).lower() == "file" else None,
                metadata={
                    "handle_type": _first(row, "Type", "type"),
                    "name": _first(row, "Name", "name"),
                    "access": _first(row, "Access", "access"),
                },
                confidence=0.6,
                source_analyzer="memory",
            )
        )

    if not artifacts:
        warnings.append("Volatility document contained no recognized process/connection/module records.")
    return artifacts, warnings


def map_autopsy(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    for row in document.get("files") or []:
        path = _first(row, "path", "Path", "full_path", "name")
        artifacts.append(
            _base(
                "file", row,
                timestamp=_first(row, "modified", "modified_time", "mtime", "created", "crtime"),
                timezone=document.get("timezone") or default_tz,
                file_path=path,
                file_hash=_first(row, "sha256", "SHA256", "hash", "md5"),
                metadata={
                    "size": _first(row, "size", "Size"),
                    "md5": _first(row, "md5", "MD5"),
                    "sha1": _first(row, "sha1", "SHA1"),
                    "mime_type": _first(row, "mime_type", "MIME Type", "mime"),
                    "created": _first(row, "created", "crtime", "Created"),
                    "modified": _first(row, "modified", "mtime", "Modified"),
                    "accessed": _first(row, "accessed", "atime", "Accessed"),
                    "deleted": _first(row, "deleted", "Deleted"),
                    "source": "autopsy",
                },
                confidence=0.85,
                source_analyzer="disk",
            )
        )
    return artifacts, ([] if artifacts else ["Autopsy document contained no file records."])


def map_browser(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    browser = document.get("browser") or "unknown"
    profile = document.get("profile") or "default"

    for row in document.get("history") or []:
        url = _first(row, "url", "URL", "uri")
        artifacts.append(
            _base(
                "browser_history", row,
                timestamp=_timestamp(row, "visit_time", "last_visit_time", "timestamp", "time"),
                timezone=document.get("timezone") or default_tz,
                file_path=url,
                domain=extract_domain(url),
                username=_first(row, "username", "user"),
                metadata={
                    "url": url, "title": _first(row, "title", "Title"),
                    "visit_count": _first(row, "visit_count", "visits"),
                    "browser": browser, "profile": profile,
                    "transition": _first(row, "transition", "transition_type"),
                },
                confidence=0.75,
                source_analyzer="browser",
            )
        )
    for row in document.get("downloads") or []:
        url = _first(row, "url", "URL", "source_url")
        filename = _first(row, "filename", "target_path", "path", "name")
        artifacts.append(
            _base(
                "browser_download", row,
                timestamp=_timestamp(row, "start_time", "timestamp", "time"),
                timezone=document.get("timezone") or default_tz,
                file_path=filename,
                domain=extract_domain(url),
                metadata={
                    "url": url, "filename": filename,
                    "total_bytes": _first(row, "total_bytes", "size"),
                    "received_bytes": _first(row, "received_bytes", "received"),
                    "mime_type": _first(row, "mime_type", "mime"),
                    "browser": browser, "profile": profile,
                },
                confidence=0.8,
                source_analyzer="browser",
            )
        )
    for row in document.get("logins") or []:
        # Strip any plaintext password field from imported exports.
        safe_row = {k: v for k, v in row.items() if "password" not in str(k).lower()}
        artifacts.append(
            _base(
                "browser_login", safe_row,
                timestamp=_timestamp(row, "date_created", "timestamp", "time"),
                timezone=document.get("timezone") or default_tz,
                username=_first(row, "username", "user", "username_value"),
                domain=extract_domain(_first(row, "origin_url", "url", "signon_realm")),
                metadata=mask_mapping({
                    "origin_url": _first(row, "origin_url", "url", "signon_realm"),
                    "username": _first(row, "username", "user", "username_value"),
                    "has_password": bool(_first(row, "has_password", "password_value", "encrypted_password")),
                    "browser": browser, "profile": profile,
                }),
                confidence=0.7,
                source_analyzer="browser",
            )
        )
    warnings = [] if artifacts else ["Browser document contained no history/download/login records."]
    return artifacts, warnings


def map_wifi(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    for row in document.get("events") or []:
        event_type = _first(row, "event_type", "type", "event", default="unknown")
        ts = _timestamp(row, "timestamp", "time", "connection_time", "disconnection_time")
        artifacts.append(
            _base(
                "wifi_event", row,
                timestamp=ts,
                timezone=document.get("timezone") or default_tz,
                action=str(event_type),
                metadata={
                    "ssid": _first(row, "ssid", "SSID", "network"),
                    "profile": _first(row, "profile", "profile_name"),
                    "event_type": event_type,
                    "authentication": _first(row, "authentication", "auth", "security"),
                    "lab_network_id": _first(row, "lab_network_id", "network_id"),
                    "source_file": _first(row, "source_file", "source"),
                    "interface": _first(row, "interface", "adapter"),
                },
                confidence=0.75,
                source_analyzer="wifi",
            )
        )
    return artifacts, ([] if artifacts else ["Wi-Fi document contained no event records."])


def map_router(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    timestamp = _first(document, "timestamp", "time", "captured_at")
    artifacts, warnings = build_change_artifacts(
        document.get("reference"), document.get("observed"), timestamp=timestamp
    )
    for artifact in artifacts:
        artifact["timezone"] = document.get("timezone") or default_tz
    return artifacts, warnings


def map_firewall(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    for row in document.get("logs") or []:
        src = _first(row, "src_ip", "source_ip", "src", "Source")
        dst = _first(row, "dst_ip", "destination_ip", "dst", "Destination")
        artifacts.append(
            _base(
                "firewall_event", row,
                timestamp=_timestamp(row, "timestamp", "time", "date"),
                timezone=document.get("timezone") or default_tz,
                ip_address=dst,
                port=_int(_first(row, "dst_port", "destination_port", "dport", "port")),
                protocol=_first(row, "protocol", "proto"),
                action=_first(row, "action", "decision", "verdict"),
                username=_first(row, "user", "username"),
                metadata={
                    "src_ip": src, "dst_ip": dst,
                    "src_port": _first(row, "src_port", "source_port", "sport"),
                    "bytes_in": _first(row, "bytes_in", "bytes_received"),
                    "bytes_out": _first(row, "bytes_out", "bytes_sent"),
                    "rule": _first(row, "rule", "rule_id"),
                    "interface": _first(row, "interface", "iface"),
                    "direction": _first(row, "direction"),
                },
                confidence=0.75,
                source_analyzer="firewall",
            )
        )
    return artifacts, ([] if artifacts else ["Firewall document contained no log records."])


def map_aes(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    warnings: list[str] = []
    for index, row in enumerate(document.get("candidates") or [], start=1):
        key = _first(row, "key", "candidate_key", "aes_key")
        if not key:
            warnings.append(f"AES candidate #{index} has no key value and was skipped.")
            continue
        mode = str(_first(row, "mode", "aes_mode", default="CBC")).upper()
        padding = str(_first(row, "padding", default="PKCS7")).upper()
        key_encoding = str(_first(row, "key_encoding", default="hex")).lower()
        iv = _first(row, "iv", "nonce")
        iv_encoding = str(_first(row, "iv_encoding", default="hex")).lower()
        plaintext = _first(row, "plaintext", "known_plaintext")
        ciphertext = _first(row, "ciphertext", "known_ciphertext")
        plaintext_encoding = str(_first(row, "plaintext_encoding", default="utf8")).lower()
        ciphertext_encoding = str(_first(row, "ciphertext_encoding", default="hex")).lower()
        validation = validate_candidate(
            key_value=str(key),
            key_encoding=key_encoding,
            mode=mode,
            iv_value=str(iv) if iv else None,
            iv_encoding=iv_encoding,
            padding=padding,
            plaintext=str(plaintext) if plaintext is not None else None,
            plaintext_encoding=plaintext_encoding,
            ciphertext=str(ciphertext) if ciphertext is not None else None,
            ciphertext_encoding=ciphertext_encoding,
        )
        candidate_id = str(_first(row, "candidate_id", "id", default=f"CAND-{index:03d}"))
        safe_row = {
            key: (validation["masked_key"] if str(key).lower() in ("key", "candidate_key", "aes_key") else value)
            for key, value in row.items()
        }
        artifacts.append(
            _base(
                "aes_validation", safe_row,
                timestamp=_timestamp(row, "timestamp", "validated_at"),
                timezone=document.get("timezone") or default_tz,
                action=validation["result"],
                metadata={
                    "candidate_id": candidate_id,
                    "validation": validation,
                    "mode": mode,
                    "padding": padding,
                    "key_length": validation["key_length"],
                    "masked_key": validation["masked_key"],
                    "key_fingerprint": validation["key_fingerprint"],
                    "iv_present": bool(iv),
                    "known_plaintext_length": len(str(plaintext or "")),
                    "known_ciphertext_length": len(str(ciphertext or "")),
                    "key_encoding": key_encoding,
                    "ciphertext_encoding": ciphertext_encoding,
                    "plaintext_encoding": plaintext_encoding,
                },
                confidence=1.0 if validation["valid"] else 0.2,
                source_analyzer="aes",
            )
        )
    return artifacts, warnings


def _split_endpoint(value: str, port: int | None) -> tuple[str | None, int | None]:
    text = (value or "").strip().strip("[]")
    if not text or text in ("*", "0.0.0.0", "::"):
        return (None if text in ("*", "") else text), port
    if ":" in text and text.count(":") == 1:
        host, maybe_port = text.rsplit(":", 1)
        if maybe_port.isdigit():
            return host, int(maybe_port)
    return text, port


def _normalize_header(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _row_get(row: dict, mapping: dict, *aliases: str):
    for alias in aliases:
        key = mapping.get(_normalize_header(alias))
        if key is not None and row.get(key) not in (None, ""):
            return row.get(key)
    return None


def map_csv(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    rows = document.get("rows") or []
    artifacts: list[dict] = []
    warnings: list[str] = []
    for row in rows:
        mapping = {_normalize_header(k): k for k in row.keys()}
        category = str(document.get("source") or document.get("source_category") or "").lower()
        url = _row_get(row, mapping, "url", "uri")
        remote = _row_get(row, mapping, "remoteaddress", "remote_ip", "dst_ip", "destination_ip")
        pid = _int(_row_get(row, mapping, "pid", "processid"))
        ssid = _row_get(row, mapping, "ssid", "network")
        action = _row_get(row, mapping, "action", "event", "eventtype", "decision")

        if remote or (_row_get(row, mapping, "src_ip") and action):
            artifact_type = "firewall_event" if category == "firewall" else "network_connection"
        elif pid is not None:
            artifact_type = "process"
        elif ssid:
            artifact_type = "wifi_event"
        elif url:
            artifact_type = "browser_download" if _row_get(row, mapping, "filename", "target_path") else "browser_history"
        elif category == "disk":
            artifact_type = "file"
        else:
            artifact_type = "record"

        metadata = {str(k): v for k, v in row.items()}
        artifacts.append(
            _base(
                artifact_type, row,
                timestamp=_row_get(row, mapping, *_TIMESTAMP_KEYS),
                timezone=document.get("timezone") or default_tz,
                process_name=_row_get(row, mapping, "process", "processname", "imagename"),
                pid=pid,
                ppid=_int(_row_get(row, mapping, "ppid", "parentpid")),
                file_path=_row_get(row, mapping, "path", "filepath", "imagepath", "filename"),
                file_hash=_row_get(row, mapping, "sha256", "hash", "md5"),
                username=_row_get(row, mapping, "user", "username", "usercontext"),
                ip_address=remote or _row_get(row, mapping, "ip", "ipaddress"),
                port=_int(_row_get(row, mapping, "remoteport", "dst_port", "port")),
                domain=_row_get(row, mapping, "domain", "host"),
                protocol=_row_get(row, mapping, "protocol", "proto"),
                action=action,
                metadata=metadata,
                confidence=0.6,
                source_analyzer=category or "csv",
            )
        )
    if not artifacts:
        warnings.append("CSV evidence contained no rows.")
    return artifacts, warnings


def map_text(document: dict, default_tz: str) -> tuple[list[dict], list[str]]:
    artifacts: list[dict] = []
    pattern = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?)\s+(?P<rest>.*)$"
    )
    for row in document.get("rows") or []:
        line = str(row.get("line") or "")
        match = pattern.match(line)
        timestamp = match.group("ts") if match else None
        artifacts.append(
            _base(
                "text_event", row,
                timestamp=timestamp,
                timezone=document.get("timezone") or default_tz,
                metadata={"line": line[:4000], "line_number": row.get("line_number")},
                confidence=0.3,
                source_analyzer="text",
            )
        )
    return artifacts, ([] if artifacts else ["Text evidence contained no lines."])


ADAPTERS: dict[str, Adapter] = {
    "forenx.v1": map_forenx,
    "volatility3": map_volatility,
    "autopsy": map_autopsy,
    "browser": map_browser,
    "wifi": map_wifi,
    "router": map_router,
    "firewall": map_firewall,
    "aes": map_aes,
    "csv": map_csv,
    "text": map_text,
}


def register_adapter(schema: str, adapter: Adapter) -> None:
    ADAPTERS[schema] = adapter


def map_document(loaded: LoadedDocument, default_tz: str) -> tuple[list[dict], list[str]]:
    adapter = ADAPTERS.get(loaded.schema, map_forenx)
    document = dict(loaded.document)
    document.setdefault("timezone", default_tz)
    document["source_category"] = loaded.source_category
    artifacts, warnings = adapter(document, default_tz)
    warnings = list(loaded.warnings) + warnings
    for artifact in artifacts:
        artifact["_source_category"] = loaded.source_category
        artifact["_origin"] = loaded.origin
        artifact["_schema"] = loaded.schema
    return artifacts, warnings
