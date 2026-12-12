from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from ..models.evidence import SOURCE_CATEGORIES


class EvidenceUpdate(BaseModel):
    source_category: str | None = None
    evidence_owner: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=5000)
    acquisition_timestamp: str | None = None

    @field_validator("source_category")
    @classmethod
    def _category(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if value not in SOURCE_CATEGORIES:
            raise ValueError(f"source_category must be one of {SOURCE_CATEGORIES}")
        return value


class EvidenceVerifyRequest(BaseModel):
    reference_sha256: str | None = Field(default=None, max_length=64)

    @field_validator("reference_sha256")
    @classmethod
    def _hex(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        value = value.strip().lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("reference_sha256 must be a 64-character hexadecimal SHA-256 digest")
        return value


class EvidenceAcknowledgeRequest(BaseModel):
    note: str = Field(min_length=5, max_length=2000)
    confirmation: bool = False

    @field_validator("confirmation")
    @classmethod
    def _confirmed(cls, value: bool) -> bool:
        if not value:
            raise ValueError("You must explicitly confirm the integrity mismatch acknowledgement")
        return value
