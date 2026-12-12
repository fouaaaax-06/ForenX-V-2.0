from __future__ import annotations

from pydantic import BaseModel, Field


class ArtifactNoteUpdate(BaseModel):
    note: str = Field(default="", max_length=2000)
