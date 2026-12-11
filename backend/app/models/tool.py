import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin


class ToolPermission(Base, TimestampMixin):
    """Allowlist and permission policy for sandboxed demonstration tools."""

    __tablename__ = "tool_permissions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tool_name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    permission_tier: Mapped[str] = mapped_column(String(32), nullable=False)  # read_only | action_taking
    is_allowlisted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_human_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allow_untrusted_trigger: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allowed_args_schema: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ToolExecution(Base, TimestampMixin):
    """Audit record of requested, blocked, approved, or executed tool calls."""

    __tablename__ = "tool_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    tool_name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    requested_by_source: Mapped[str] = mapped_column(String(64), nullable=False)
    arguments_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # executed | blocked | pending_approval | rejected | invalid_args
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    output_json: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
