from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from ..utils.timeutils import utcnow


class AESValidation(Base):
    __tablename__ = "aes_validations"

    id: Mapped[int] = mapped_column(primary_key=True)
    validation_id: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    evidence_source_id: Mapped[int | None] = mapped_column(
        ForeignKey("evidence_sources.id", ondelete="SET NULL")
    )
    candidate_id: Mapped[str] = mapped_column(String(80), default="")
    algorithm: Mapped[str] = mapped_column(String(20), default="AES")
    mode: Mapped[str] = mapped_column(String(20), default="CBC")
    key_length: Mapped[int] = mapped_column(Integer, default=256)
    padding: Mapped[str] = mapped_column(String(20), default="PKCS7")
    iv_present: Mapped[bool] = mapped_column(Boolean, default=False)
    known_plaintext: Mapped[str] = mapped_column(Text, default="")
    known_ciphertext: Mapped[str] = mapped_column(Text, default="")
    validation_result: Mapped[str] = mapped_column(String(20), default="error")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    parameters: Mapped[dict | None] = mapped_column("parameters", JSON)
    masked_key: Mapped[str] = mapped_column(String(80), default="")
    key_fingerprint: Mapped[str] = mapped_column(String(32), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="aes_validations")
    evidence_source = relationship("EvidenceSource", back_populates="aes_validations")
