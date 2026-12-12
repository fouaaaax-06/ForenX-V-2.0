from __future__ import annotations

from pydantic import BaseModel, Field


class HypothesisCreate(BaseModel):
    description: str = Field(min_length=10, max_length=5000)
    confidence: float = Field(default=0.3, ge=0.0, le=1.0)
    status: str = "proposed"
    notes: str = Field(default="", max_length=5000)


class HypothesisUpdate(BaseModel):
    description: str | None = Field(default=None, min_length=10, max_length=5000)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    status: str | None = None
    notes: str | None = Field(default=None, max_length=5000)


class HypothesisEvidenceCreate(BaseModel):
    artifact_id: str | None = None
    finding_id: str | None = None
    stance: str = "supports"
    note: str = Field(default="", max_length=2000)
