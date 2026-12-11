from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class AuditRecord(Base):
    __tablename__ = "audit_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    sequence: Mapped[int] = mapped_column(unique=True, index=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    arguments_hash: Mapped[str] = mapped_column(String(64))
    policy_decision: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(String(500))
    execution_latency_ms: Mapped[float] = mapped_column(Float)
    policy_version: Mapped[str] = mapped_column(String(64))
    response_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    upstream_server_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approved_server_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    requested_endpoint: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    manifest_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    record_version: Mapped[int] = mapped_column(default=2)
    previous_hash: Mapped[str] = mapped_column(String(64))
    record_hash: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


class AuditChainHead(Base):
    __tablename__ = "audit_chain_heads"

    id: Mapped[int] = mapped_column(primary_key=True)
    sequence: Mapped[int] = mapped_column(default=0)
    record_hash: Mapped[str] = mapped_column(String(64), default="0" * 64)
