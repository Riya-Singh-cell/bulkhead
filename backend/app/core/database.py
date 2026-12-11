from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy import inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import settings


class Base(DeclarativeBase):
    pass


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine_kwargs = {"connect_args": connect_args}
if settings.database_url.startswith("postgresql"):
    engine_kwargs["pool_preconnect"] = True
engine = create_engine(settings.database_url, **engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db() -> Generator[Session, None, None]:
    with SessionLocal() as db:
        yield db


def ensure_schema_columns() -> None:
    inspector = inspect(engine)
    upgrades = {
        "tool_calls": {
            "policy_reason": "TEXT NOT NULL DEFAULT ''",
            "policy_version": "VARCHAR(64) NOT NULL DEFAULT ''",
            "arguments_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
        },
        "approvals": {
            "manifest_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
            "upstream_server_id": "VARCHAR(64)",
        },
        "agents": {
            "credential_hash": "VARCHAR(64)",
        },
        "tool_manifests": {
            "last_action": "VARCHAR(32) NOT NULL DEFAULT ''",
            "emergency_disabled_by": "VARCHAR(320)",
            "emergency_disabled_reason": "VARCHAR(500)",
            "disabled_at": "TIMESTAMP",
            "server_id": "VARCHAR(64)",
            "canonical_endpoint": "TEXT",
            "server_identity_fingerprint": "VARCHAR(64)",
        },
        "manifest_approval_events": {
            "server_id": "VARCHAR(64)",
            "canonical_endpoint": "VARCHAR(2048) NOT NULL DEFAULT ''",
            "server_identity_fingerprint": "VARCHAR(64) NOT NULL DEFAULT ''",
        },
        "audit_records": {
            "upstream_server_id": "VARCHAR(64)",
            "approved_server_fingerprint": "VARCHAR(64)",
            "requested_endpoint": "VARCHAR(2048)",
            "manifest_hash": "VARCHAR(64)",
            "record_version": "INTEGER NOT NULL DEFAULT 1",
        },
    }
    tables = set(inspector.get_table_names())
    with engine.begin() as connection:
        for table, columns_to_add in upgrades.items():
            if table not in tables:
                continue
            existing_columns = {column["name"] for column in inspector.get_columns(table)}
            for name, definition in columns_to_add.items():
                if name not in existing_columns:
                    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {definition}"))
    if "tool_manifests" in tables:
        indexes = inspector.get_indexes("tool_manifests")
        with engine.begin() as connection:
            for index in indexes:
                if index.get("unique") and index.get("column_names") == ["tool_name"] and index.get("name"):
                    quoted_name = engine.dialect.identifier_preparer.quote(index["name"])
                    connection.execute(text(f"DROP INDEX IF EXISTS {quoted_name}"))
            connection.execute(text(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_manifest_server_tool "
                "ON tool_manifests (server_id, tool_name)"
            ))
            connection.execute(text(
                "UPDATE tool_manifests SET status = 'quarantined', last_action = 'LEGACY_UNBOUND' "
                "WHERE server_id IS NULL AND status = 'approved'"
            ))


def ensure_sqlite_phase4_columns() -> None:
    ensure_schema_columns()
