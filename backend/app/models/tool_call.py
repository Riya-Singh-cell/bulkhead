from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ToolCall(Base):
    __tablename__ = "tool_calls"

    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    tool_name: Mapped[str] = mapped_column(String(128))
    policy_decision: Mapped[str] = mapped_column(String(32), default="ALLOW")
    latency_ms: Mapped[float] = mapped_column(Float)
    response_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    policy_reason: Mapped[str] = mapped_column(String(500), default="")
    policy_version: Mapped[str] = mapped_column(String(64), default="")
    arguments_hash: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
