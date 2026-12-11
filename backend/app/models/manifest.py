from datetime import UTC, datetime

from sqlalchemy import DateTime, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ToolManifest(Base):
    __tablename__ = "tool_manifests"
    __table_args__ = (
        UniqueConstraint("server_id", "tool_name", name="uq_manifest_server_tool"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    canonical_endpoint: Mapped[str | None] = mapped_column(Text, nullable=True)
    server_identity_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    description: Mapped[str] = mapped_column(String(2000), default="")
    input_schema: Mapped[dict] = mapped_column(JSON)
    manifest_hash: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    quarantined_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_action: Mapped[str] = mapped_column(String(32), default="")
    emergency_disabled_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    emergency_disabled_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
