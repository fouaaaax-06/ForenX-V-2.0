"""JSON report export."""

from __future__ import annotations

import json
from pathlib import Path

from ..utils.jsonutil import json_safe


def build_json(path: Path, result: dict, custody: list[dict], *, options: dict | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "forenx.report.v1",
        "result": json_safe(result),
        "chain_of_custody": json_safe(custody),
        "report_options": json_safe(options or {}),
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return path
