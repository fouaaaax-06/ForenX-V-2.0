from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from ..utils.timeutils import utcnow


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_key: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(60), default="general")
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    conditions: Mapped[dict | None] = mapped_column("conditions", JSON)
    required_artifacts: Mapped[list | None] = mapped_column("required_artifacts", JSON)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    builtin: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[str] = mapped_column(String(20), default="1.0")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class DetectionFinding(Base):
    __tablename__ = "detection_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    rule_key: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    rule_name: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(60), default="general")
    artifact_ids: Mapped[list | None] = mapped_column("artifact_ids", JSON)
    explanation: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="open", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="")
    meta: Mapped[dict | None] = mapped_column("meta", JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="findings")


class ThreatScore(Base):
    __tablename__ = "threat_scores"

    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    level: Mapped[str] = mapped_column(String(20), default="informational", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    factors: Mapped[list | None] = mapped_column("factors", JSON)
    positive_evidence: Mapped[list | None] = mapped_column("positive_evidence", JSON)
    negative_evidence: Mapped[list | None] = mapped_column("negative_evidence", JSON)
    limitations: Mapped[list | None] = mapped_column("limitations", JSON)
    weights: Mapped[dict | None] = mapped_column("weights", JSON)
    computed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    investigation = relationship("Investigation")
