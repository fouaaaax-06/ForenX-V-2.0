"""Pipeline stage 1 — evidence input loading.

Accepts JSON/CSV/TXT and ZIP archives containing laboratory artifacts.
Windows memory images can be analyzed with fixed, offline Volatility 3 plugins.
Raw disk images remain unsupported unless prepared Autopsy/TSK output is imported.
"""

from __future__ import annotations

import csv
import io
import json
import re
import shutil
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..config import get_settings
from ..schemas.pipeline import InputDocument
from ..utils.files import is_zip, safe_extract_zip
from .errors import PipelineInputError
from .volatility_runner import analyze_windows_memory_image

settings = get_settings()


@dataclass
class LoadedDocument:
    document: dict[str, Any]
    schema: str
    source_category: str
    origin: str
    warnings: list[str] = field(default_factory=list)


_JSON_SCHEMAS = {
    "forenx.v1": "forenx.v1",
    "forenx": "forenx.v1",
    "canonical": "forenx.v1",
    "volatility3": "volatility3",
    "volatility": "volatility3",
    "autopsy": "autopsy",
    "sleuthkit": "autopsy",
    "tsk": "autopsy",
    "browser": "browser",
    "wifi": "wifi",
    "router": "router",
    "firewall": "firewall",
    "aes": "aes",
    "csv": "csv",
    "text": "text",
}


def detect_schema(document: dict, source_category: str) -> str:
    explicit = str(document.get("schema") or document.get("format") or "").strip().lower()
    if explicit in _JSON_SCHEMAS:
        return _JSON_SCHEMAS[explicit]

    keys = set(document.keys())
    if {"processes", "connections"} & keys or "plugins" in keys:
        return "volatility3"
    if "reference" in keys and "observed" in keys:
        return "router"
    if "candidates" in keys:
        return "aes"
    if "history" in keys or "downloads" in keys:
        return "browser"
    if "events" in keys and any(k in keys for k in ("ssid", "wifi", "profiles")):
        return "wifi"
    if "logs" in keys:
        return "firewall"
    if "files" in keys:
        return "autopsy"
    if "artifacts" in keys:
        return "forenx.v1"
    if "rows" in keys:
        return "csv"

    mapping = {
        "memory": "volatility3",
        "disk": "autopsy",
        "browser": "browser",
        "wifi": "wifi",
        "router": "router",
        "firewall": "firewall",
        "aes": "aes",
        "csv": "csv",
    }
    return mapping.get(source_category, "forenx.v1")


def _validate_document(document: dict) -> dict:
    try:
        model = InputDocument.model_validate(document)
    except ValidationError as exc:
        messages = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}" for error in exc.errors()
        )
        raise PipelineInputError(f"Malformed forensic input: {messages}") from exc
    return model.model_dump(by_alias=True, exclude_none=True) | {
        key: value for key, value in document.items() if key not in InputDocument.model_fields
    }


def _wrap_top_level_list(items: list, source_category: str) -> dict:
    if source_category == "memory" and items and isinstance(items[0], dict):
        sample = {str(k).lower() for k in items[0]}
        if "pid" in sample:
            return {"schema": "volatility3", "processes": items}
        if "remoteaddress" in sample or "remote_address" in sample:
            return {"schema": "volatility3", "connections": items}
    if source_category == "disk":
        return {"schema": "autopsy", "files": items}
    if source_category == "browser":
        return {"schema": "browser", "history": items}
    if source_category == "wifi":
        return {"schema": "wifi", "events": items}
    if source_category == "firewall":
        return {"schema": "firewall", "logs": items}
    if source_category == "aes":
        return {"schema": "aes", "candidates": items}
    return {"schema": "forenx.v1", "artifacts": items}


def parse_json_bytes(raw: bytes, source_category: str, origin: str) -> LoadedDocument:
    if len(raw) > settings.max_upload_bytes:
        raise PipelineInputError("JSON evidence exceeds the configured size limit")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PipelineInputError("JSON evidence must be UTF-8 encoded") from exc
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PipelineInputError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    if isinstance(parsed, list):
        parsed = _wrap_top_level_list(parsed, source_category)
    if not isinstance(parsed, dict):
        raise PipelineInputError("Top-level JSON must be an object or an array of artifacts")
    document = _validate_document(parsed)
    schema = detect_schema(document, source_category)
    return LoadedDocument(document=document, schema=schema, source_category=source_category, origin=origin)


def _guess_category(name: str, fallback: str) -> str:
    text = name.lower()
    if any(token in text for token in ("volatility", "memory", "pslist", "pstree", "netscan")):
        return "memory"
    if any(token in text for token in ("autopsy", "sleuth", "disk", "filesystem", "tsk")):
        return "disk"
    if any(token in text for token in ("browser", "chrome", "firefox", "history", "download")):
        return "browser"
    if any(token in text for token in ("wifi", "wlan", "wireless", "ssid")):
        return "wifi"
    if any(token in text for token in ("router", "pfsense", "cisco", "firewall-config")):
        return "router"
    if any(token in text for token in ("firewall", "iptables", "pflog")):
        return "firewall"
    if "aes" in text or "crypto" in text:
        return "aes"
    return fallback


def _parse_csv(raw: bytes, source_category: str, origin: str) -> LoadedDocument:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PipelineInputError("CSV evidence must be UTF-8 encoded") from exc
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames:
        raise PipelineInputError("CSV evidence has no header row")
    rows = []
    for index, row in enumerate(reader):
        if index >= 100_000:
            raise PipelineInputError("CSV evidence exceeds the 100,000 row limit")
        rows.append({str(k).strip(): v for k, v in row.items() if k is not None})
    document = _validate_document({"schema": "csv", "rows": rows})
    return LoadedDocument(document=document, schema="csv", source_category=source_category, origin=origin)


def parse_router_text(text: str) -> dict:
    """Parse a simple sectioned `key value` router configuration export."""
    config: dict[str, Any] = {}
    section: dict[str, Any] = config
    section_name = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "!", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section_name = stripped[1:-1].strip()
            section = config.setdefault(section_name, {})
            continue
        if stripped.startswith("}"):
            section = config
            section_name = ""
            continue
        parts = re.split(r"[\s=]+", stripped, maxsplit=1)
        if len(parts) == 2:
            key, value = parts[0], parts[1].strip().strip('"')
            if section_name:
                section[key] = value
            else:
                config[key] = value
        elif stripped.endswith("{"):
            section_name = stripped[:-1].strip()
            section = config.setdefault(section_name, {})
    return config


def _parse_text(raw: bytes, source_category: str, origin: str) -> LoadedDocument:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
    if source_category == "router":
        config = parse_router_text(text)
        if config:
            document = _validate_document({"schema": "router", "observed": config})
            return LoadedDocument(
                document=document,
                schema="router",
                source_category=source_category,
                origin=origin,
                warnings=["Router configuration imported as observed-only; no reference configuration is attached."],
            )
    rows = [
        {"line_number": index + 1, "line": line}
        for index, line in enumerate(text.splitlines())
        if line.strip()
    ]
    document = _validate_document({"schema": "text", "rows": rows})
    return LoadedDocument(document=document, schema="text", source_category=source_category, origin=origin)


def _parse_zip(path: Path, source_category: str, origin: str) -> list[LoadedDocument]:
    if not is_zip(path):
        raise PipelineInputError("File is not a valid ZIP archive")
    workdir = Path(tempfile.mkdtemp(prefix="forenx_zip_", dir=settings.tmp_dir))
    try:
        extracted = safe_extract_zip(
            path,
            workdir,
            allowed_extensions={".json", ".csv", ".txt", ".log", ".conf", ".cfg", ".ini"},
            max_total_bytes=settings.max_archive_bytes,
            max_entries=settings.max_zip_entries,
        )
        if not extracted:
            raise PipelineInputError("ZIP archive contains no supported forensic artifacts")
        documents: list[LoadedDocument] = []
        for member in extracted:
            category = _guess_category(member.name, source_category)
            documents.extend(
                load_path(member, category, origin=f"{origin}:{member.relative_to(workdir).as_posix()}")
            )
        return documents
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def load_path(path: Path, source_category: str, origin: str | None = None) -> list[LoadedDocument]:
    origin = origin or path.name
    suffix = path.suffix.lower()
    if suffix in {".raw", ".mem", ".vmem", ".dmp"} and source_category == "memory":
        document, warnings = analyze_windows_memory_image(
            path, settings.volatility_timeout_seconds
        )
        return [
            LoadedDocument(
                document=document,
                schema="volatility3",
                source_category=source_category,
                origin=origin,
                warnings=warnings,
            )
        ]
    if suffix == ".zip":
        return _parse_zip(path, source_category, origin)
    raw = path.read_bytes()
    if suffix == ".json":
        return [parse_json_bytes(raw, source_category, origin)]
    if suffix == ".csv":
        return [_parse_csv(raw, source_category, origin)]
    if suffix in {".txt", ".log", ".conf", ".cfg", ".ini", ".xml"}:
        if suffix == ".xml":
            # XML is preserved as a text record; no unsafe XML entity parsing.
            return [_parse_text(raw, source_category, origin)]
        return [_parse_text(raw, source_category, origin)]
    raise PipelineInputError(
        f"Raw '{suffix or 'unknown'}' evidence cannot be parsed directly. "
        "Import prepared Autopsy/Volatility JSON or CSV results through the evidence module."
    )


def load_documents(path: Path, source_category: str) -> list[LoadedDocument]:
    return load_path(path, source_category)
