from datetime import UTC, datetime

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ManifestApprovalEvent(Base):
    __tablename__ = "manifest_approval_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    server_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    canonical_endpoint: Mapped[str] = mapped_column(String(2048), default="")
    server_identity_fingerprint: Mapped[str] = mapped_column(String(64), default="")
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    previous_status: Mapped[str] = mapped_column(String(32))
    new_status: Mapped[str] = mapped_column(String(32))
    administrator_id: Mapped[str] = mapped_column(String(64))
    administrator_email: Mapped[str] = mapped_column(String(320))
    action: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(String(500), default="")
    previous_manifest_hash: Mapped[str] = mapped_column(String(64))
    new_manifest_hash: Mapped[str] = mapped_column(String(64))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
