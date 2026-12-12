from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class InputDocument(BaseModel):
    """Top-level forensic JSON document.

    Adapter-specific collections are optional; the schema mapper validates the
    ones relevant to the detected format. Unknown top-level keys are preserved
    so that original evidence fields are never discarded.
    """

    model_config = ConfigDict(extra="allow")

    schema_id: str | None = Field(default=None, alias="schema")
    source: str | None = None
    timezone: str | None = None
    case_id: str | None = None
    evidence_id: str | None = None
    artifacts: list[dict[str, Any]] | None = None
    processes: list[dict[str, Any]] | None = None
    connections: list[dict[str, Any]] | None = None
    dlls: list[dict[str, Any]] | None = None
    handles: list[dict[str, Any]] | None = None
    files: list[dict[str, Any]] | None = None
    history: list[dict[str, Any]] | None = None
    downloads: list[dict[str, Any]] | None = None
    logins: list[dict[str, Any]] | None = None
    events: list[dict[str, Any]] | None = None
    logs: list[dict[str, Any]] | None = None
    candidates: list[dict[str, Any]] | None = None
    reference: dict[str, Any] | None = None
    observed: dict[str, Any] | None = None
    rows: list[dict[str, Any]] | None = None

    @field_validator("artifacts", "processes", "connections", "dlls", "handles", "files",
                     "history", "downloads", "logins", "events", "logs", "candidates", "rows")
    @classmethod
    def _list_of_objects(cls, value):
        if value is None:
            return value
        if not isinstance(value, list):
            raise ValueError("must be a JSON array")
        for item in value:
            if not isinstance(item, dict):
                raise ValueError("each array entry must be a JSON object")
        return value


class PipelineRunRequest(BaseModel):
    evidence_ids: list[str] | None = None
    time_window_seconds: int = Field(default=300, ge=10, le=86400)
    min_relationship_confidence: float = Field(default=0.35, ge=0.0, le=1.0)
    replace_existing: bool = True
    notes: str = Field(default="", max_length=2000)


class RuleUpdateRequest(BaseModel):
    enabled: bool | None = None
    severity: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    conditions: dict[str, Any] | None = None

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str | None) -> str | None:
        if value is not None and value not in ("informational", "low", "medium", "high", "critical"):
            raise ValueError("invalid severity")
        return value


class ScoringWeightsUpdate(BaseModel):
    weights: dict[str, float]

    @field_validator("weights")
    @classmethod
    def _weights(cls, value: dict[str, float]) -> dict[str, float]:
        allowed = {
            "artifact_suspicion", "rule_severity", "source_diversity",
            "temporal_correlation", "network_evidence", "evidence_integrity",
            "uncertainty_penalty",
        }
        unknown = set(value) - allowed
        if unknown:
            raise ValueError(f"unknown weight keys: {sorted(unknown)}")
        for key, weight in value.items():
            if not 0.0 <= float(weight) <= 1.0:
                raise ValueError(f"weight '{key}' must be between 0 and 1")
        return value
