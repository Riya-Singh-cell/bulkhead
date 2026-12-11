from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.manifest import ToolManifest
from app.models.upstream_server import UpstreamServer
from app.services.audit_service import append_audit_record


def lock_upstream_server(db: Session, server_id: str) -> UpstreamServer | None:
    db.execute(
        update(UpstreamServer)
        .where(UpstreamServer.server_id == server_id)
        .values(status=UpstreamServer.status)
    )
    return db.scalar(
        select(UpstreamServer)
        .where(UpstreamServer.server_id == server_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def record_server_audit(
    db: Session,
    server: UpstreamServer,
    action: str,
    reason: str,
    *,
    actor_id: str = "system",
    actor_email: str = "system",
    previous_endpoint: str = "",
    previous_fingerprint: str = "",
) -> None:
    append_audit_record(db, {
        "event_type": "upstream_server_transition",
        "event_id": uuid4().hex,
        "upstream_server_id": server.server_id,
        "approved_server_fingerprint": server.identity_fingerprint or "",
        "requested_endpoint": server.canonical_endpoint,
        "manifest_hash": "",
        "tool_name": "",
        "action": action,
        "administrator_id": actor_id,
        "administrator_email": actor_email,
        "reason": reason,
        "response_metadata": {
            "event_type": "upstream_server_transition",
            "server_id": server.server_id,
            "action": action,
            "status": server.status,
            "previous_endpoint": previous_endpoint,
            "requested_endpoint": server.canonical_endpoint,
            "previous_fingerprint": previous_fingerprint,
            "current_fingerprint": server.identity_fingerprint,
            "reason": reason,
        },
    })


def quarantine_server_manifests(db: Session, server: UpstreamServer, reason: str) -> None:
    manifests = db.scalars(
        select(ToolManifest).where(ToolManifest.server_id == server.server_id)
    ).all()
    for manifest in manifests:
        if manifest.status != "emergency_disabled":
            manifest.status = "quarantined"
            manifest.last_action = "SERVER_IDENTITY_CHANGED"
            manifest.quarantined_reason = reason


def quarantine_upstream_server(
    db: Session,
    server: UpstreamServer,
    reason: str,
) -> None:
    if server.status != "quarantined":
        server.status = "quarantined"
        quarantine_server_manifests(db, server, reason)
        record_server_audit(db, server, "IDENTITY_VERIFICATION_FAILED", reason)
