from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class UpstreamServer(Base):
    __tablename__ = "upstream_servers"

    server_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    canonical_endpoint: Mapped[str] = mapped_column(Text)
    transport_type: Mapped[str] = mapped_column(String(32), default="streamable-http")
    authentication_config_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    identity_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    allow_private_development: Mapped[bool] = mapped_column(Boolean, default=False)
    registered_by: Mapped[str] = mapped_column(String(320))
    approved_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    registration_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    last_verification_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
