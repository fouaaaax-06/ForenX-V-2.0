from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from ..utils.timeutils import utcnow

SOURCE_CATEGORIES = (
    "disk",
    "memory",
    "browser",
    "wifi",
    "router",
    "firewall",
    "aes",
    "generic_json",
    "csv",
    "text",
    "archive",
)


class EvidenceSource(Base):
    __tablename__ = "evidence_sources"

    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(500), nullable=False)
    file_type: Mapped[str] = mapped_column(String(40), default="")
    source_category: Mapped[str] = mapped_column(String(40), default="generic_json", nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    reference_sha256: Mapped[str | None] = mapped_column(String(64))
    hash_status: Mapped[str] = mapped_column(String(30), default="unverified", nullable=False)
    import_timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    acquisition_timestamp: Mapped[datetime | None] = mapped_column(DateTime)
    evidence_owner: Mapped[str] = mapped_column(String(160), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(30), default="imported", nullable=False)
    analysis_state: Mapped[str] = mapped_column(String(30), default="pending", nullable=False)
    analysis_message: Mapped[str] = mapped_column(Text, default="")
    acknowledged_mismatch: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    meta: Mapped[dict | None] = mapped_column("meta", JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="evidence_sources")
    artifacts = relationship("Artifact", back_populates="evidence_source")
    custody_records = relationship("ChainOfCustody", back_populates="evidence_source")
    aes_validations = relationship("AESValidation", back_populates="evidence_source")

    @property
    def analysis_blocked(self) -> bool:
        return self.hash_status == "mismatch" and not self.acknowledged_mismatch
