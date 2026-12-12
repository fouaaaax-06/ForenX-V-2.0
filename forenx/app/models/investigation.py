from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from ..utils.timeutils import utcnow

CASE_STATUSES = (
    "created",
    "evidence_imported",
    "analysis_in_progress",
    "correlation_completed",
    "report_generated",
    "closed",
)
SEVERITIES = ("informational", "low", "medium", "high", "critical")


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    investigator_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
    incident_date: Mapped[datetime | None] = mapped_column(DateTime)
    incident_type: Mapped[str] = mapped_column(String(80), default="unspecified")
    status: Mapped[str] = mapped_column(String(40), default="created", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="")
    conclusion: Mapped[str] = mapped_column(Text, default="")
    archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    threat_score: Mapped[float | None] = mapped_column(Float)
    threat_level: Mapped[str | None] = mapped_column(String(20))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime)

    investigator = relationship("User", back_populates="investigations")
    evidence_sources = relationship(
        "EvidenceSource", back_populates="investigation", cascade="all, delete-orphan"
    )
    artifacts = relationship("Artifact", back_populates="investigation", cascade="all, delete-orphan")
    relationships = relationship(
        "ArtifactRelationship", back_populates="investigation", cascade="all, delete-orphan"
    )
    findings = relationship("DetectionFinding", back_populates="investigation", cascade="all, delete-orphan")
    timeline_events = relationship("TimelineEvent", back_populates="investigation", cascade="all, delete-orphan")
    hypotheses = relationship("Hypothesis", back_populates="investigation", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="investigation", cascade="all, delete-orphan")
    custody_records = relationship(
        "ChainOfCustody", back_populates="investigation", cascade="all, delete-orphan"
    )
    aes_validations = relationship("AESValidation", back_populates="investigation", cascade="all, delete-orphan")
    analysis_runs = relationship("AnalysisRun", back_populates="investigation", cascade="all, delete-orphan")

    @property
    def is_closed(self) -> bool:
        return self.status == "closed"
