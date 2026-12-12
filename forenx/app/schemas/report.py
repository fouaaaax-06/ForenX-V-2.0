from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class ReportGenerateRequest(BaseModel):
    format: str = "pdf"
    include_full_timeline: bool = False
    selected_timeline_ids: list[int] | None = None
    conclusion: str | None = Field(default=None, max_length=20000)
    recommendations: str | None = Field(default=None, max_length=20000)
    limitations: str | None = Field(default=None, max_length=20000)

    @field_validator("format")
    @classmethod
    def _format(cls, value: str) -> str:
        value = value.lower()
        if value not in ("pdf", "html", "json", "csv"):
            raise ValueError("format must be one of pdf, html, json, csv")
        return value
