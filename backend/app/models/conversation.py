import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, utc_now


class Conversation(Base, TimestampMixin):
    """Tracks multi-turn sessions and accumulated risk progression."""

    __tablename__ = "conversations"
    __table_args__ = (UniqueConstraint("owner_id", "external_session_id", name="uq_conversations_owner_external_session"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    external_session_id: Mapped[Optional[str]] = mapped_column(String(120), nullable=True, index=True)
    owner_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    title: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    turn_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    accumulated_risk: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    peak_risk: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    conversation_decision: Mapped[str] = mapped_column(String(32), default="ALLOW", nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)  # active | flagged | blocked | closed
    retention_turns: Mapped[int] = mapped_column(Integer, default=20, nullable=False)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    messages: Mapped[List["ConversationMessage"]] = relationship(
        "ConversationMessage", back_populates="conversation", cascade="all, delete-orphan", order_by="ConversationMessage.turn_index"
    )


class ConversationMessage(Base, TimestampMixin):
    """Individual message turn within a conversation with per-turn risk and provenance."""

    __tablename__ = "conversation_messages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    conversation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("conversations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)  # user | assistant | system | tool | external
    source_type: Mapped[str] = mapped_column(String(64), default="user_input", nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    turn_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    accumulated_risk_after: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), default="ALLOW", nullable=False)
    attack_indicators: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    multi_turn_flags: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    was_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    conversation: Mapped["Conversation"] = relationship("Conversation", back_populates="messages")
