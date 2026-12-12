"""CSV report export (sectioned key/value plus tabular findings)."""

from __future__ import annotations

import csv
from pathlib import Path


def build_csv(path: Path, result: dict, custody: list[dict], *, options: dict | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    investigation = result.get("investigation") or {}
    summary = result.get("summary") or {}
    threat = result.get("threat_score") or {}
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["section", "field", "value"])

        def row(section, field, value):
            writer.writerow([section, field, value if value is not None else ""])

        row("report", "generated_at", result.get("generated_at"))
        row("report", "case_id", investigation.get("case_id"))
        row("report", "case_name", investigation.get("name"))
        row("report", "investigator", investigation.get("investigator"))
        row("report", "status", investigation.get("status"))
        row("report", "threat_score", threat.get("score"))
        row("report", "threat_level", threat.get("level"))
        row("report", "confidence", threat.get("confidence"))
        for key, value in summary.items():
            if isinstance(value, (str, int, float)) or value is None:
                row("summary", key, value)

        for evidence in result.get("evidence_integrity") or []:
            row("evidence", "evidence_id", evidence.get("evidence_id"))
            row("evidence", "filename", evidence.get("filename"))
            row("evidence", "category", evidence.get("source_category"))
            row("evidence", "sha256", evidence.get("sha256"))
            row("evidence", "reference_sha256", evidence.get("reference_sha256"))
            row("evidence", "hash_status", evidence.get("hash_status"))
            row("evidence", "analysis_state", evidence.get("analysis_state"))
            row("evidence", "synthetic", evidence.get("synthetic"))

        for finding in result.get("findings") or []:
            row("finding", "finding_id", finding.get("finding_id"))
            row("finding", "rule", finding.get("rule_key"))
            row("finding", "name", finding.get("rule_name"))
            row("finding", "severity", finding.get("severity"))
            row("finding", "confidence", finding.get("confidence"))
            row("finding", "status", finding.get("status"))
            row("finding", "explanation", finding.get("explanation"))
            row("finding", "recommendation", finding.get("recommendation"))

        for event in result.get("timeline") or []:
            row("timeline", "time", event.get("event_time"))
            row("timeline", "source", event.get("source_category"))
            row("timeline", "severity", event.get("severity"))
            row("timeline", "title", event.get("title"))
            row("timeline", "selected", event.get("selected_for_report"))
            row("timeline", "confidence", event.get("confidence"))

        for item in result.get("aes_validations") or []:
            row("aes", "candidate_id", item.get("candidate_id"))
            row("aes", "mode", item.get("mode"))
            row("aes", "key_length", item.get("key_length"))
            row("aes", "result", item.get("validation_result"))
            row("aes", "masked_key", item.get("masked_key"))
            row("aes", "fingerprint", item.get("key_fingerprint"))

        for record in custody:
            row("custody", "seq", record.get("seq"))
            row("custody", "timestamp", record.get("timestamp"))
            row("custody", "actor", record.get("actor"))
            row("custody", "action", record.get("action"))
            row("custody", "evidence_id", record.get("evidence_id"))
            row("custody", "record_hash", record.get("record_hash"))
            row("custody", "description", record.get("description"))

        for factor in threat.get("factors") or []:
            row("threat_factor", "factor", factor.get("label"))
            row("threat_factor", "weight", factor.get("weight"))
            row("threat_factor", "raw", factor.get("raw"))
            row("threat_factor", "contribution", factor.get("contribution"))
            row("threat_factor", "explanation", factor.get("explanation"))

        for limitation in result.get("limitations") or []:
            row("limitation", "text", limitation)
        for recommendation in result.get("recommendations") or []:
            row("recommendation", recommendation.get("source"), recommendation.get("text"))
    return path
