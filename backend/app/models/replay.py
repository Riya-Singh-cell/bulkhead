from datetime import UTC, datetime

from sqlalchemy import DateTime, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ReplayRun(Base):
    __tablename__ = "replay_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    replay_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    source_session_id: Mapped[str] = mapped_column(String(64), index=True)
    mode: Mapped[str] = mapped_column(String(32), default="simulated")
    status: Mapped[str] = mapped_column(String(32), default="completed")
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(UTC))


class ReplayStep(Base):
    __tablename__ = "replay_steps"

    id: Mapped[int] = mapped_column(primary_key=True)
    replay_id: Mapped[str] = mapped_column(String(64), index=True)
    step_index: Mapped[int] = mapped_column()
    tool_name: Mapped[str] = mapped_column(String(128))
    recorded_decision: Mapped[str] = mapped_column(String(32))
    replay_decision: Mapped[str] = mapped_column(String(32))
    diverged: Mapped[bool] = mapped_column(default=False)
    arguments_hash: Mapped[str] = mapped_column(String(64))
    simulated_response: Mapped[dict] = mapped_column(JSON, default=dict)
