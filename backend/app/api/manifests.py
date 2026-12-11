from datetime import UTC, datetime
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.manifest import ToolManifest
from app.models.manifest_history import ManifestApprovalEvent
from app.models.upstream_server import UpstreamServer
from app.models.user import User
from app.mcp.proxy import UpstreamUnavailableError, list_upstream_tools
from app.services.audit_service import append_audit_record
from app.services.manifest_service import canonical_manifest, manifest_hash
from app.services.upstream_registry import lock_upstream_server, quarantine_upstream_server
from app.services.upstream_security import UpstreamSecurityError, target_from_server

router = APIRouter(prefix="/manifests", tags=["tool-manifests"])


class ManifestActionRequest(BaseModel):
    confirm: bool
    reason: str = Field(default="", max_length=500)


@router.get("")
def list_manifests(
    server_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    query = select(ToolManifest).order_by(ToolManifest.tool_name.asc())
    if server_id:
        query = query.where(ToolManifest.server_id == server_id)
    return db.scalars(query).all()


@router.get("/history")
def list_manifest_history(
    tool_name: str | None = Query(default=None, max_length=128),
    server_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    query = select(ManifestApprovalEvent).order_by(ManifestApprovalEvent.id.desc())
    if tool_name:
        query = query.where(ManifestApprovalEvent.tool_name == tool_name)
    if server_id:
        query = query.where(ManifestApprovalEvent.server_id == server_id)
    return db.scalars(query).all()


def _require_confirmation(payload: ManifestActionRequest) -> None:
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit administrator confirmation is required")


def _require_administrator(user: User) -> None:
    if user.role != "administrator":
        raise HTTPException(status_code=403, detail="Administrator approval required")


def _lock_manifest(db: Session, server_id: str, tool_name: str) -> ToolManifest | None:
    db.execute(
        update(ToolManifest)
        .where(
            ToolManifest.server_id == server_id,
            ToolManifest.tool_name == tool_name,
        )
        .values(status=ToolManifest.status)
    )
    return db.scalar(
        select(ToolManifest)
        .where(
            ToolManifest.server_id == server_id,
            ToolManifest.tool_name == tool_name,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _record_transition(
    db: Session,
    manifest: ToolManifest,
    server: UpstreamServer,
    user: User,
    action: str,
    previous_status: str,
    new_status: str,
    previous_hash: str,
    new_hash: str,
    reason: str,
) -> ManifestApprovalEvent:
    event = ManifestApprovalEvent(
        event_id=uuid4().hex,
        server_id=server.server_id,
        canonical_endpoint=server.canonical_endpoint,
        server_identity_fingerprint=server.identity_fingerprint or "",
        tool_name=manifest.tool_name,
        previous_status=previous_status,
        new_status=new_status,
        administrator_id=str(user.id),
        administrator_email=user.email,
        action=action,
        occurred_at=datetime.now(UTC),
        reason=reason,
        previous_manifest_hash=previous_hash,
        new_manifest_hash=new_hash,
    )
    db.add(event)
    append_audit_record(db, {
        "event_type": "manifest_state_transition",
        "event_id": event.event_id,
        "upstream_server_id": server.server_id,
        "approved_server_fingerprint": server.identity_fingerprint,
        "requested_endpoint": server.canonical_endpoint,
        "manifest_hash": new_hash,
        "tool_name": manifest.tool_name,
        "action": action,
        "administrator_id": str(user.id),
        "administrator_email": user.email,
        "previous_status": previous_status,
        "new_status": new_status,
        "reason": reason,
        "previous_manifest_hash": previous_hash,
        "new_manifest_hash": new_hash,
    })
    return event


async def _current_tool(db: Session, server: UpstreamServer, tool_name: str) -> dict:
    if server.status != "approved":
        raise HTTPException(status_code=409, detail="Upstream server is not approved")
    try:
        discovered = await list_upstream_tools(target_from_server(server))
    except UpstreamSecurityError as exc:
        quarantine_upstream_server(db, server, str(exc))
        db.commit()
        raise HTTPException(status_code=409, detail=f"Upstream identity verification failed: {exc}") from exc
    except UpstreamUnavailableError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    current_tool = next((tool for tool in discovered if tool["name"] == tool_name), None)
    if current_tool is None:
        raise HTTPException(status_code=404, detail="Tool is not present on the configured upstream")
    server.last_verification_timestamp = datetime.now(UTC)
    return current_tool


@router.post("/{server_id}/{tool_name}/approve")
async def approve_manifest(
    server_id: str,
    tool_name: str,
    payload: ManifestActionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_administrator(user)
    _require_confirmation(payload)
    server = lock_upstream_server(db, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Upstream server not found")
    current_tool = await _current_tool(db, server, tool_name)
    manifest = _lock_manifest(db, server_id, tool_name)
    if manifest is None:
        db.rollback()
        raise HTTPException(status_code=404, detail="Manifest not found")
    if manifest.status == "approved":
        db.rollback()
        raise HTTPException(status_code=409, detail="Manifest is already approved")

    previous_hash = manifest.manifest_hash
    previous_status = manifest.status
    current_hash = manifest_hash(
        current_tool,
        server_id=server.server_id,
        canonical_endpoint=server.canonical_endpoint,
        server_identity_fingerprint=server.identity_fingerprint or "",
    )
    stored_content_hash = manifest_hash({
        "name": manifest.tool_name,
        "description": manifest.description,
        "inputSchema": manifest.input_schema,
    }, server_id=server.server_id, canonical_endpoint=manifest.canonical_endpoint or "",
        server_identity_fingerprint=manifest.server_identity_fingerprint or "")
    stored_content_matches_upstream = (
        canonical_manifest({
            "name": manifest.tool_name,
            "description": manifest.description,
            "inputSchema": manifest.input_schema,
        }, server_id=server.server_id, canonical_endpoint=manifest.canonical_endpoint or "",
            server_identity_fingerprint=manifest.server_identity_fingerprint or "")
        == canonical_manifest(
            current_tool,
            server_id=server.server_id,
            canonical_endpoint=server.canonical_endpoint,
            server_identity_fingerprint=server.identity_fingerprint or "",
        )
    )
    manifest.description = current_tool.get("description") or ""
    manifest.input_schema = current_tool.get("inputSchema") or {}
    manifest.server_id = server.server_id
    manifest.canonical_endpoint = server.canonical_endpoint
    manifest.server_identity_fingerprint = server.identity_fingerprint
    manifest.manifest_hash = current_hash
    manifest.status = "approved"
    manifest.last_action = "APPROVE"
    manifest.quarantined_reason = None
    manifest.approved_by = user.email
    manifest.approved_at = datetime.now(UTC)
    manifest.emergency_disabled_by = None
    manifest.emergency_disabled_reason = None
    manifest.disabled_at = None
    event = _record_transition(
        db, manifest, server, user, "APPROVE", previous_status, "approved",
        previous_hash, current_hash, payload.reason.strip(),
    )
    db.commit()
    db.refresh(manifest)
    return {
        "manifest": manifest,
        "event_id": event.event_id,
        "previous_hash": previous_hash,
        "stored_content_hash": stored_content_hash,
        "upstream_hash": current_hash,
        "stored_content_matches_upstream": stored_content_matches_upstream,
    }


@router.post("/{server_id}/{tool_name}/revoke")
def revoke_manifest(
    server_id: str,
    tool_name: str,
    payload: ManifestActionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_administrator(user)
    _require_confirmation(payload)
    server = lock_upstream_server(db, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Upstream server not found")
    manifest = _lock_manifest(db, server_id, tool_name)
    if manifest is None:
        db.rollback()
        raise HTTPException(status_code=404, detail="Manifest not found")
    if manifest.status != "approved":
        db.rollback()
        raise HTTPException(status_code=409, detail=f"Cannot revoke manifest in {manifest.status} status")

    previous_status = manifest.status
    current_hash = manifest.manifest_hash
    reason = payload.reason.strip()
    manifest.status = "quarantined"
    manifest.last_action = "REVOKE"
    manifest.quarantined_reason = reason or "Approval revoked by administrator"
    event = _record_transition(
        db, manifest, server, user, "REVOKE", previous_status, "quarantined",
        current_hash, current_hash, reason,
    )
    db.commit()
    db.refresh(manifest)
    return {"manifest": manifest, "event_id": event.event_id}


@router.post("/{server_id}/{tool_name}/emergency-disable")
def emergency_disable_manifest(
    server_id: str,
    tool_name: str,
    payload: ManifestActionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_administrator(user)
    _require_confirmation(payload)
    server = lock_upstream_server(db, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Upstream server not found")
    manifest = _lock_manifest(db, server_id, tool_name)
    if manifest is None:
        db.rollback()
        raise HTTPException(status_code=404, detail="Manifest not found")
    if manifest.status == "emergency_disabled":
        db.rollback()
        raise HTTPException(status_code=409, detail="Tool is already emergency-disabled")

    previous_status = manifest.status
    current_hash = manifest.manifest_hash
    reason = payload.reason.strip()
    manifest.status = "emergency_disabled"
    manifest.last_action = "EMERGENCY_DISABLE"
    manifest.emergency_disabled_by = user.email
    manifest.emergency_disabled_reason = reason or "Emergency disabled by administrator"
    manifest.disabled_at = datetime.now(UTC)
    event = _record_transition(
        db, manifest, server, user, "EMERGENCY_DISABLE", previous_status, "emergency_disabled",
        current_hash, current_hash, reason,
    )
    db.commit()
    db.refresh(manifest)
    return {"manifest": manifest, "event_id": event.event_id}
