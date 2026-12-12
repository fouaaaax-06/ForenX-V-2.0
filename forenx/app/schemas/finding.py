from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class FindingUpdate(BaseModel):
    status: str | None = None
    notes: str | None = Field(default=None, max_length=5000)

    @field_validator("status")
    @classmethod
    def _status(cls, value: str | None) -> str | None:
        if value is not None and value not in ("open", "confirmed", "false_positive", "needs_review"):
            raise ValueError("invalid finding status")
        return value
