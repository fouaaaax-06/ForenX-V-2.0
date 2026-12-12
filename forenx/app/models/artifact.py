from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from ..utils.timeutils import utcnow


class Artifact(Base):
    __tablename__ = "artifacts"

    id: Mapped[int] = mapped_column(primary_key=True)
    artifact_id: Mapped[str] = mapped_column(String(60), unique=True, index=True, nullable=False)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    evidence_source_id: Mapped[int] = mapped_column(
        ForeignKey("evidence_sources.id", ondelete="CASCADE"), index=True, nullable=False
    )
    artifact_type: Mapped[str] = mapped_column(String(50), index=True, nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime, index=True)
    original_timestamp: Mapped[str | None] = mapped_column(String(120))
    timezone: Mapped[str] = mapped_column(String(60), default="UTC")
    process_name: Mapped[str | None] = mapped_column(String(255), index=True)
    pid: Mapped[int | None] = mapped_column(Integer, index=True)
    ppid: Mapped[int | None] = mapped_column(Integer)
    file_path: Mapped[str | None] = mapped_column(String(1000), index=True)
    file_hash: Mapped[str | None] = mapped_column(String(128), index=True)
    username: Mapped[str | None] = mapped_column(String(160))
    ip_address: Mapped[str | None] = mapped_column(String(64), index=True)
    port: Mapped[int | None] = mapped_column(Integer)
    domain: Mapped[str | None] = mapped_column(String(255), index=True)
    protocol: Mapped[str | None] = mapped_column(String(20))
    action: Mapped[str | None] = mapped_column(String(40))
    network: Mapped[dict | None] = mapped_column("network", JSON)
    meta: Mapped[dict | None] = mapped_column("meta", JSON)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    source_analyzer: Mapped[str] = mapped_column(String(80), default="pipeline")
    is_suspicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspicion_reasons: Mapped[list | None] = mapped_column("suspicion_reasons", JSON)
    raw: Mapped[dict | None] = mapped_column("raw", JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="artifacts")
    evidence_source = relationship("EvidenceSource", back_populates="artifacts")

    @property
    def display_time(self) -> str:
        from ..utils.timeutils import iso_utc

        return iso_utc(self.timestamp) or "unknown"


class ArtifactRelationship(Base):
    __tablename__ = "artifact_relationships"

    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source_artifact_id: Mapped[int] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    target_artifact_id: Mapped[int] = mapped_column(
        ForeignKey("artifacts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    relationship_type: Mapped[str] = mapped_column(String(60), index=True, nullable=False)
    criteria: Mapped[dict | None] = mapped_column("criteria", JSON)
    time_delta_seconds: Mapped[float | None] = mapped_column(Float)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="relationships")
    source_artifact = relationship("Artifact", foreign_keys=[source_artifact_id])
    target_artifact = relationship("Artifact", foreign_keys=[target_artifact_id])
