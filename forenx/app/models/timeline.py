from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from ..utils.timeutils import utcnow


class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    artifact_id: Mapped[int | None] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), index=True
    )
    event_time: Mapped[datetime | None] = mapped_column(DateTime, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    source_category: Mapped[str] = mapped_column(String(40), default="unknown")
    artifact_type: Mapped[str] = mapped_column(String(50), default="unknown")
    severity: Mapped[str] = mapped_column(String(20), default="informational")
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    selected_for_report: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    investigator_note: Mapped[str] = mapped_column(Text, default="")
    meta: Mapped[dict | None] = mapped_column("meta", JSON)

    investigation = relationship("Investigation", back_populates="timeline_events")
    artifact = relationship("Artifact")
