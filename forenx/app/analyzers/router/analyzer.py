"""Router configuration comparison.

Changes are reported, not automatically classified as malicious. The analyzer
flags changes to security-relevant directives for investigator review.
"""

from __future__ import annotations

from typing import Any

from ..common import SENSITIVE_ROUTER_DIRECTIVES, lower
from ...utils.jsonutil import canonical_json, json_safe

_ID_KEYS = ("name", "id", "interface", "destination", "network", "seq", "rule", "zone")


def _is_sensitive(path: str) -> bool:
    text = lower(path)
    return any(directive in text for directive in SENSITIVE_ROUTER_DIRECTIVES)


def _stable_key(item: dict, index: int) -> str:
    for key in _ID_KEYS:
        if key in item and item[key] not in (None, ""):
            return f"{key}={item[key]}"
    return f"index={index}"


def diff_config(reference: Any, observed: Any, path: str = "") -> list[dict]:
    changes: list[dict] = []

    if isinstance(reference, dict) and isinstance(observed, dict):
        for key in sorted(set(reference) | set(observed)):
            child = f"{path}.{key}" if path else str(key)
            if key not in observed:
                changes.append(_change(child, "removed", reference.get(key), None))
            elif key not in reference:
                changes.append(_change(child, "added", None, observed.get(key)))
            else:
                changes.extend(diff_config(reference[key], observed[key], child))
        return changes

    if isinstance(reference, list) and isinstance(observed, list):
        ref_map = {_stable_key(item, i): item for i, item in enumerate(reference) if isinstance(item, dict)}
        obs_map = {_stable_key(item, i): item for i, item in enumerate(observed) if isinstance(item, dict)}
        if ref_map or obs_map:
            for key in sorted(set(ref_map) | set(obs_map)):
                child = f"{path}[{key}]"
                if key not in obs_map:
                    changes.append(_change(child, "removed", ref_map[key], None))
                elif key not in ref_map:
                    changes.append(_change(child, "added", None, obs_map[key]))
                else:
                    changes.extend(diff_config(ref_map[key], obs_map[key], child))
            return changes
        # Scalar or unordered list: compare canonical forms
        if canonical_json(reference) != canonical_json(observed):
            changes.append(_change(path or "config", "modified", reference, observed))
        return changes

    if canonical_json(reference) != canonical_json(observed):
        changes.append(_change(path or "config", "modified", reference, observed))
    return changes


def _change(path: str, change_type: str, reference: Any, observed: Any) -> dict:
    return {
        "path": path,
        "section": path.split(".")[0].split("[")[0] if path else "config",
        "change_type": change_type,
        "reference": json_safe(reference),
        "observed": json_safe(observed),
        "sensitive": _is_sensitive(path),
    }


def build_change_artifacts(reference: dict | None, observed: dict | None, timestamp: Any = None) -> tuple[list[dict], list[str]]:
    warnings: list[str] = []
    if observed is None:
        warnings.append("Router observed configuration is missing; no comparison performed.")
        return [], warnings
    if reference is None:
        warnings.append(
            "No reference router configuration was supplied; changes cannot be determined. "
            "Import a reference configuration to enable comparison."
        )
        return [], warnings

    changes = diff_config(reference, observed)
    artifacts: list[dict] = []
    for change in changes:
        sensitive = change["sensitive"]
        artifacts.append(
            {
                "artifact_type": "router_config_change",
                "timestamp": timestamp,
                "action": change["change_type"],
                "file_path": change["path"],
                "metadata": {
                    **change,
                    "suspicion_reasons": (
                        ["Security-relevant router directive differs from the reference configuration"]
                        if sensitive else []
                    ),
                    "interpretation": (
                        "Configuration change detected. A change is not inherently malicious; "
                        "validate against change-control records."
                    ),
                },
                "confidence": 0.9,
                "source_analyzer": "router",
            }
        )
    return artifacts, warnings
