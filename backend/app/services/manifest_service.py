import hashlib
import json
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.manifest import ToolManifest
from app.services.audit_service import append_audit_record


def canonical_manifest(
    tool: dict,
    *,
    server_id: str,
    canonical_endpoint: str,
    server_identity_fingerprint: str,
) -> str:
    return json.dumps(
        {
            "server": {
                "server_id": server_id,
                "canonical_endpoint": canonical_endpoint,
                "identity_fingerprint": server_identity_fingerprint,
            },
            "tool": {
                "name": tool["name"],
                "description": tool.get("description") or "",
                "inputSchema": tool.get("inputSchema") or {},
            },
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def manifest_hash(
    tool: dict,
    *,
    server_id: str,
    canonical_endpoint: str,
    server_identity_fingerprint: str,
) -> str:
    return hashlib.sha256(canonical_manifest(
        tool,
        server_id=server_id,
        canonical_endpoint=canonical_endpoint,
        server_identity_fingerprint=server_identity_fingerprint,
    ).encode()).hexdigest()


def sync_discovered_tools(
    db: Session,
    server,
    tools: list[dict],
    *,
    commit: bool = True,
) -> list[ToolManifest]:
    manifests = []
    for tool in tools:
        db.execute(
            update(ToolManifest)
            .where(
                ToolManifest.server_id == server.server_id,
                ToolManifest.tool_name == tool["name"],
            )
            .values(status=ToolManifest.status)
        )
        existing = db.scalar(
            select(ToolManifest)
            .where(
                ToolManifest.server_id == server.server_id,
                ToolManifest.tool_name == tool["name"],
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        digest = manifest_hash(
            tool,
            server_id=server.server_id,
            canonical_endpoint=server.canonical_endpoint,
            server_identity_fingerprint=server.identity_fingerprint,
        )
        if existing is None:
            existing = ToolManifest(
                server_id=server.server_id,
                canonical_endpoint=server.canonical_endpoint,
                server_identity_fingerprint=server.identity_fingerprint,
                tool_name=tool["name"],
                description=tool.get("description") or "",
                input_schema=tool.get("inputSchema") or {},
                manifest_hash=digest,
                status="pending",
            )
            db.add(existing)
            db.flush()
        elif (
            existing.manifest_hash != digest
            or existing.canonical_endpoint != server.canonical_endpoint
            or existing.server_identity_fingerprint != server.identity_fingerprint
        ):
            previous_hash = existing.manifest_hash
            previous_status = existing.status
            existing.description = tool.get("description") or ""
            existing.input_schema = tool.get("inputSchema") or {}
            existing.canonical_endpoint = server.canonical_endpoint
            existing.server_identity_fingerprint = server.identity_fingerprint
            if existing.status != "emergency_disabled":
                existing.status = "quarantined"
                existing.quarantined_reason = "Upstream tool manifest changed; administrator reapproval required"
            existing.last_action = "MANIFEST_CHANGED"
            existing.manifest_hash = digest
            append_audit_record(db, {
                "event_type": "manifest_state_transition",
                "event_id": uuid4().hex,
                "upstream_server_id": server.server_id,
                "approved_server_fingerprint": server.identity_fingerprint,
                "requested_endpoint": server.canonical_endpoint,
                "manifest_hash": digest,
                "tool_name": existing.tool_name,
                "action": "MANIFEST_CHANGED",
                "administrator_id": "system",
                "administrator_email": "system",
                "previous_status": previous_status,
                "new_status": existing.status,
                "reason": "Upstream manifest hash changed; explicit administrator approval required",
                "previous_manifest_hash": previous_hash,
                "new_manifest_hash": digest,
            })
        manifests.append(existing)
    if commit:
        db.commit()
    return manifests


def verify_manifest(db: Session, server, tool: dict) -> tuple[bool, str]:
    db.execute(
        update(ToolManifest)
        .where(
            ToolManifest.server_id == server.server_id,
            ToolManifest.tool_name == tool["name"],
        )
        .values(status=ToolManifest.status)
    )
    existing = db.scalar(
        select(ToolManifest)
        .where(
            ToolManifest.server_id == server.server_id,
            ToolManifest.tool_name == tool["name"],
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if existing is None:
        return False, "Tool manifest is not registered"
    current_hash = manifest_hash(
        tool,
        server_id=server.server_id,
        canonical_endpoint=server.canonical_endpoint,
        server_identity_fingerprint=server.identity_fingerprint,
    )
    if (
        existing.canonical_endpoint != server.canonical_endpoint
        or existing.server_identity_fingerprint != server.identity_fingerprint
        or existing.manifest_hash != current_hash
    ):
        if existing.status != "emergency_disabled":
            existing.status = "quarantined"
            existing.last_action = "MANIFEST_CHANGED"
            existing.quarantined_reason = "Upstream tool manifest changed; administrator reapproval required"
        return False, "Tool manifest changed and is quarantined"
    if existing.status == "emergency_disabled":
        return False, f"Tool is emergency-disabled by {existing.emergency_disabled_by or 'administrator'}: {existing.emergency_disabled_reason or 'no reason supplied'}"
    if existing.status != "approved":
        if existing.last_action == "REVOKE":
            return False, "Tool approval was revoked; tool is quarantined"
        if existing.last_action in {"MANIFEST_CHANGED", "SERVER_IDENTITY_CHANGED"}:
            return False, "Tool manifest changed and is quarantined; administrator approval required"
        return False, f"Tool manifest status is {existing.status}; administrator approval required"
    return True, "Tool manifest approved"
