from datetime import UTC, datetime
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.config import settings
from app.core.database import get_db
from app.models.manifest import ToolManifest
from app.models.upstream_server import UpstreamServer
from app.models.user import User
from app.mcp.proxy import UpstreamUnavailableError, list_upstream_tools
from app.services.upstream_registry import (
    lock_upstream_server,
    quarantine_server_manifests,
    record_server_audit,
)
from app.services.upstream_security import (
    UpstreamSecurityError,
    canonicalize_endpoint,
    development_fingerprint,
    normalize_fingerprint,
    private_network_allowed,
    resolve_and_validate_endpoint,
    target_from_server,
    validate_endpoint_policy,
    validate_auth_config_ref,
)

router = APIRouter(prefix="/upstream-servers", tags=["upstream-servers"])


class UpstreamServerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    endpoint: str = Field(min_length=1, max_length=2048)
    transport_type: str = Field(default="streamable-http", pattern="^streamable-http$")
    authentication_config_ref: str | None = Field(default=None, max_length=128)
    identity_fingerprint: str | None = Field(default=None, max_length=72)
    allow_private_development: bool = False


class UpstreamServerPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    endpoint: str | None = Field(default=None, min_length=1, max_length=2048)
    transport_type: str | None = Field(default=None, pattern="^streamable-http$")
    authentication_config_ref: str | None = Field(default=None, max_length=128)
    identity_fingerprint: str | None = Field(default=None, max_length=72)
    allow_private_development: bool | None = None


class ConfirmAction(BaseModel):
    confirm: bool
    reason: str = Field(default="", max_length=500)


def _require_admin(user: User) -> None:
    if user.role != "administrator":
        raise HTTPException(status_code=403, detail="Administrator permission required")


def _allow_private_development(server_flag: bool) -> bool:
    return private_network_allowed(
        settings.app_env,
        settings.allow_private_mcp_development,
        server_flag,
    )


async def _validated_endpoint(endpoint: str, allow_private: bool) -> str:
    try:
        canonical = canonicalize_endpoint(endpoint)
        validate_endpoint_policy(
            canonical,
            app_env=settings.app_env,
            allow_private_development=allow_private,
        )
        await resolve_and_validate_endpoint(
            canonical,
            allow_private_development=allow_private,
        )
        return canonical
    except UpstreamSecurityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _fingerprint(endpoint: str, server_id: str, supplied: str | None) -> str:
    if endpoint.startswith("http://"):
        expected = development_fingerprint(server_id, endpoint)
        if supplied is not None:
            try:
                normalized = normalize_fingerprint(supplied)
            except UpstreamSecurityError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            if normalized != expected:
                raise HTTPException(
                    status_code=422,
                    detail="Development fingerprint is derived from the server ID and endpoint",
                )
        return expected
    if supplied is None:
        raise HTTPException(
            status_code=422,
            detail="HTTPS upstreams require an out-of-band verified SHA-256 TLS certificate fingerprint",
        )
    try:
        return normalize_fingerprint(supplied)
    except UpstreamSecurityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _get_server(db: Session, server_id: str) -> UpstreamServer:
    server = db.get(UpstreamServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Upstream server not found")
    return server


def _lock_server(db: Session, server_id: str) -> UpstreamServer:
    server = lock_upstream_server(db, server_id)
    if server is None:
        db.rollback()
        raise HTTPException(status_code=404, detail="Upstream server not found")
    return server


@router.get("")
def list_servers(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    return db.scalars(select(UpstreamServer).order_by(UpstreamServer.name.asc())).all()


@router.post("", status_code=201)
async def register_server(
    payload: UpstreamServerCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    server_id = f"ups_{uuid4().hex[:24]}"
    allow_private = _allow_private_development(payload.allow_private_development)
    canonical = await _validated_endpoint(payload.endpoint, allow_private)
    try:
        validate_auth_config_ref(payload.authentication_config_ref)
    except UpstreamSecurityError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    fingerprint = _fingerprint(canonical, server_id, payload.identity_fingerprint)
    server = UpstreamServer(
        server_id=server_id,
        name=payload.name.strip(),
        canonical_endpoint=canonical,
        transport_type=payload.transport_type,
        authentication_config_ref=payload.authentication_config_ref,
        identity_fingerprint=fingerprint,
        status="pending",
        allow_private_development=payload.allow_private_development,
        registered_by=user.email,
        registration_timestamp=datetime.now(UTC),
    )
    db.add(server)
    record_server_audit(
        db, server, "REGISTER", "Server registered pending explicit approval",
        actor_id=str(user.id), actor_email=user.email,
    )
    db.commit()
    db.refresh(server)
    return server


@router.patch("/{server_id}")
async def modify_server(
    server_id: str,
    payload: UpstreamServerPatch,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    server = _lock_server(db, server_id)
    values = payload.model_dump(exclude_unset=True)
    previous_endpoint = server.canonical_endpoint
    previous_fingerprint = server.identity_fingerprint or ""
    identity_changed = any(
        key in values for key in {
            "endpoint", "transport_type", "authentication_config_ref",
            "identity_fingerprint", "allow_private_development",
        }
    )
    private_flag = values.get("allow_private_development", server.allow_private_development)
    canonical = server.canonical_endpoint
    if "endpoint" in values:
        canonical = await _validated_endpoint(values["endpoint"], _allow_private_development(private_flag))
    elif "allow_private_development" in values:
        await _validated_endpoint(canonical, _allow_private_development(private_flag))

    transport_type = values.get("transport_type", server.transport_type)
    if transport_type != "streamable-http":
        raise HTTPException(status_code=422, detail="Unsupported transport type")
    supplied_fingerprint = values.get("identity_fingerprint", server.identity_fingerprint)
    if "endpoint" in values and "identity_fingerprint" not in values:
        supplied_fingerprint = None
    fingerprint = _fingerprint(canonical, server_id, supplied_fingerprint)
    if "name" in values:
        server.name = values["name"].strip()
    if "authentication_config_ref" in values:
        try:
            validate_auth_config_ref(values["authentication_config_ref"])
        except UpstreamSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        server.authentication_config_ref = values["authentication_config_ref"]
    server.canonical_endpoint = canonical
    server.transport_type = transport_type
    server.allow_private_development = private_flag
    server.identity_fingerprint = fingerprint

    if identity_changed:
        server.status = "pending"
        server.approved_by = None
        server.approved_at = None
        server.last_verification_timestamp = None
        quarantine_server_manifests(
            db, server, "Upstream server configuration changed; tool reapproval required"
        )
    record_server_audit(
        db,
        server,
        "CONFIGURE",
        "Identity-affecting server configuration changed" if identity_changed else "Server name changed",
        actor_id=str(user.id),
        actor_email=user.email,
        previous_endpoint=previous_endpoint,
        previous_fingerprint=previous_fingerprint,
    )
    db.commit()
    db.refresh(server)
    return server


@router.post("/{server_id}/verify")
async def verify_server_identity(
    server_id: str,
    payload: ConfirmAction,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit administrator confirmation is required")
    server = _lock_server(db, server_id)
    if server.status == "disabled":
        db.rollback()
        raise HTTPException(status_code=409, detail="Disabled server must be reconfigured before verification")
    try:
        tools = await list_upstream_tools(target_from_server(server), allow_pending=True)
    except UpstreamSecurityError as exc:
        server.status = "quarantined"
        quarantine_server_manifests(db, server, str(exc))
        record_server_audit(
            db, server, "IDENTITY_VERIFICATION_FAILED", str(exc),
            actor_id=str(user.id), actor_email=user.email,
        )
        db.commit()
        raise HTTPException(status_code=409, detail=f"Upstream identity verification failed: {exc}") from exc
    except UpstreamUnavailableError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    server.last_verification_timestamp = datetime.now(UTC)
    record_server_audit(
        db, server, "IDENTITY_VERIFIED",
        f"Verified server identity and discovered {len(tools)} tools",
        actor_id=str(user.id), actor_email=user.email,
    )
    db.commit()
    return {
        "server_id": server.server_id,
        "identity_fingerprint": server.identity_fingerprint,
        "last_verification_timestamp": server.last_verification_timestamp,
        "discovered_tool_count": len(tools),
    }


@router.post("/{server_id}/approve")
async def approve_server(
    server_id: str,
    payload: ConfirmAction,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit administrator confirmation is required")
    server = _lock_server(db, server_id)
    if server.status == "approved":
        raise HTTPException(status_code=409, detail="Upstream server is already approved")
    if server.status == "disabled":
        raise HTTPException(status_code=409, detail="Disabled server must be reconfigured before approval")
    try:
        tools = await list_upstream_tools(target_from_server(server), allow_pending=True)
    except UpstreamSecurityError as exc:
        server.status = "quarantined"
        quarantine_server_manifests(db, server, str(exc))
        record_server_audit(
            db, server, "IDENTITY_VERIFICATION_FAILED", str(exc),
            actor_id=str(user.id), actor_email=user.email,
        )
        db.commit()
        raise HTTPException(status_code=409, detail=f"Upstream identity verification failed: {exc}") from exc
    except UpstreamUnavailableError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    server.status = "approved"
    server.approved_by = user.email
    server.approved_at = datetime.now(UTC)
    server.last_verification_timestamp = server.approved_at
    record_server_audit(
        db, server, "APPROVE", payload.reason.strip() or "Upstream server explicitly approved",
        actor_id=str(user.id), actor_email=user.email,
    )
    db.commit()
    db.refresh(server)
    return {"server": server, "discovered_tool_count": len(tools)}


@router.post("/{server_id}/disable")
def disable_server(
    server_id: str,
    payload: ConfirmAction,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    _require_admin(user)
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Explicit administrator confirmation is required")
    server = _lock_server(db, server_id)
    if server.status == "disabled":
        raise HTTPException(status_code=409, detail="Upstream server is already disabled")
    server.status = "disabled"
    quarantine_server_manifests(db, server, "Upstream server was disabled by an administrator")
    record_server_audit(
        db, server, "DISABLE", payload.reason.strip() or "Disabled by administrator",
        actor_id=str(user.id), actor_email=user.email,
    )
    db.commit()
    db.refresh(server)
    return server
