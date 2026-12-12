from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from ..models.investigation import CASE_STATUSES, SEVERITIES


class InvestigationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = Field(default="", max_length=20000)
    incident_date: datetime | None = None
    incident_type: str = Field(default="unspecified", max_length=80)
    severity: str = "medium"
    notes: str = Field(default="", max_length=20000)

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str) -> str:
        value = value.lower()
        if value not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        return value


class InvestigationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=20000)
    incident_date: datetime | None = None
    incident_type: str | None = Field(default=None, max_length=80)
    severity: str | None = None
    notes: str | None = Field(default=None, max_length=20000)
    conclusion: str | None = Field(default=None, max_length=20000)

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str | None) -> str | None:
        if value is None:
            return value
        value = value.lower()
        if value not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        return value


class InvestigationStatusUpdate(BaseModel):
    status: str
    note: str = Field(default="", max_length=5000)

    @field_validator("status")
    @classmethod
    def _status(cls, value: str) -> str:
        if value not in CASE_STATUSES:
            raise ValueError(f"status must be one of {CASE_STATUSES}")
        return value
