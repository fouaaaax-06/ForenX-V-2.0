"""JSON helpers, hashing and secret masking."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|candidate[_-]?key|^key$|credential|cookie|authorization)",
    re.IGNORECASE,
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def json_safe(value: Any) -> Any:
    """Recursively convert values into JSON-serializable structures."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:  # pragma: no cover - defensive
            return str(value)
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(v) for v in value]
    return str(value)


def mask_secret(value: Any, visible: int = 4) -> str:
    """Mask a secret for display. Never returns the full value."""
    if value is None:
        return "—"
    text = str(value)
    if len(text) <= visible * 2:
        return "*" * max(4, len(text))
    return f"{text[:visible]}{'*' * min(12, len(text) - visible * 2)}{text[-visible:]}"


def mask_mapping(value: Any) -> Any:
    """Mask values of sensitive-looking keys inside a nested structure."""
    if isinstance(value, dict):
        masked: dict[str, Any] = {}
        for key, item in value.items():
            if _SENSITIVE_KEY_RE.search(str(key)) and not isinstance(item, (dict, list)):
                masked[key] = mask_secret(item)
            else:
                masked[key] = mask_mapping(item)
        return masked
    if isinstance(value, list):
        return [mask_mapping(item) for item in value]
    return value


def key_fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def truncate(value: Any, limit: int = 300) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"
