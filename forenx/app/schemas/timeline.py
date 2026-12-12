from __future__ import annotations

from pydantic import BaseModel, Field


class TimelineEventUpdate(BaseModel):
    selected_for_report: bool | None = None
    investigator_note: str | None = Field(default=None, max_length=2000)
