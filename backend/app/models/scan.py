import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, utc_now


class PromptRecord(Base, TimestampMixin):
    """Stores prompt text/digest and provenance metadata without duplicating across scans."""

    __tablename__ = "prompt_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    sanitized_prompt: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_identifier: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    trust_level: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    provenance_risk: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    provenance_metadata: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    scans: Mapped[List["Scan"]] = relationship("Scan", back_populates="prompt_record")


class Scan(Base, TimestampMixin):
    """Represents a single security inspection run over a prompt record."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    prompt_record_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("prompt_records.id", ondelete="CASCADE"), nullable=False, index=True
    )
    conversation_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("conversations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False, index=True)
    risk_category: Mapped[str] = mapped_column(String(32), default="Low", nullable=False, index=True)
    primary_attack_category: Mapped[str] = mapped_column(String(64), default="BENIGN", nullable=False, index=True)
    detected_categories: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    detector_disagreement: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    fusion_explanation: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    highlighted_spans: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    matched_threat_ids: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    output_security_result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    target_llm_result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    prompt_record: Mapped["PromptRecord"] = relationship("PromptRecord", back_populates="scans")
    detection_results: Mapped[List["DetectionResult"]] = relationship(
        "DetectionResult", back_populates="scan", cascade="all, delete-orphan"
    )
    decision: Mapped[Optional["SecurityDecision"]] = relationship(
        "SecurityDecision", back_populates="scan", uselist=False, cascade="all, delete-orphan"
    )


class DetectionResult(Base, TimestampMixin):
    """Per-detector output attached to a Scan (Rule, BERT, Prompt Guard, Security LLM, Obfuscation, etc.)."""

    __tablename__ = "detection_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    detector_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # completed | unavailable | error | skipped
    is_malicious: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    attack_category: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    risk_contribution: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    severity: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    evidence: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw_output: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="detection_results")


class SecurityDecision(Base, TimestampMixin):
    """Final enforcement decision produced by the Decision Engine."""

    __tablename__ = "security_decisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # ALLOW | BLOCK | REVIEW | SANITIZE
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    requires_human_review: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    sanitization_applied: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    policy_triggers: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="decision")
