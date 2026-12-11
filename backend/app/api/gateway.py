import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.agents import verify_agent_credential
from app.api.auth import get_current_user
from app.core.config import settings
from app.core.database import get_db
from app.mcp.proxy import UpstreamUnavailableError, call_upstream_tool, list_upstream_tools
from app.models.agent import Agent
from app.models.approval import Approval
from app.models.manifest import ToolManifest
from app.models.session import AgentSession
from app.models.tool_call import ToolCall
from app.models.upstream_server import UpstreamServer
from app.services.audit_service import append_audit_record
from app.services.manifest_service import sync_discovered_tools, verify_manifest
from app.services.policy_service import evaluate_policy
from app.services.taint_service import add_labels, get_or_create_session
from app.services.upstream_registry import lock_upstream_server, quarantine_upstream_server
from app.services.upstream_security import (
    MCPServerTarget,
    UpstreamSecurityError,
    target_from_server,
)

router = APIRouter(prefix="/gateway", tags=["mcp-gateway"])


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=64)
    server_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict = Field(default_factory=dict)
    approval_id: str | None = Field(default=None, max_length=64)


def _call_hash(payload: ToolCallRequest) -> str:
    canonical = json.dumps(
        {
            "agent_id": payload.agent_id,
            "session_id": payload.session_id,
            "server_id": payload.server_id,
            "tool_name": payload.tool_name,
            "arguments": payload.arguments,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def _record_decision(
    db: Session,
    *,
    request_id: str,
    agent_id: str,
    session_id: str,
    server_id: str,
    server: UpstreamServer | None,
    tool_name: str,
    arguments_hash: str,
    decision: str,
    reason: str,
    policy_version: str,
    latency_ms: float = 0.0,
    response_metadata: dict | None = None,
    manifest_hash: str | None = None,
) -> dict:
    server_fingerprint = server.identity_fingerprint if server is not None else None
    requested_endpoint = server.canonical_endpoint if server is not None else None
    metadata = {
        **(response_metadata or {}),
        "upstream_server_id": server_id,
        "approved_server_fingerprint": server_fingerprint,
        "requested_endpoint": requested_endpoint,
        "manifest_hash": manifest_hash,
    }
    db.add(ToolCall(
        request_id=request_id,
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        policy_decision=decision,
        latency_ms=latency_ms,
        response_metadata=metadata,
        policy_reason=reason,
        policy_version=policy_version,
        arguments_hash=arguments_hash,
    ))
    append_audit_record(db, {
        "request_id": request_id,
        "agent_id": agent_id,
        "session_id": session_id,
        "upstream_server_id": server_id,
        "approved_server_fingerprint": server_fingerprint,
        "requested_endpoint": requested_endpoint,
        "manifest_hash": manifest_hash,
        "tool_name": tool_name,
        "arguments_hash": arguments_hash,
        "policy_decision": decision,
        "reason": reason,
        "execution_latency_ms": latency_ms,
        "policy_version": policy_version,
        "response_metadata": metadata,
    })
    return {
        "request_id": request_id,
        "decision": decision,
        "reason": reason,
        "policy_version": policy_version,
        "latency_ms": latency_ms,
        "response_metadata": metadata,
    }


@router.get("/tools")
async def tools(
    request: Request,
    server_id: str = Query(min_length=1, max_length=64),
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    if "upstream_url" in request.query_params:
        raise HTTPException(
            status_code=400,
            detail="Arbitrary upstream_url overrides are not allowed; use a registered server_id",
        )
    server = db.get(UpstreamServer, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Upstream server not found")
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
    server.last_verification_timestamp = datetime.now(UTC)
    sync_discovered_tools(db, server, discovered)
    return {
        "server_id": server.server_id,
        "server_fingerprint": server.identity_fingerprint,
        "tools": discovered,
    }


@router.post("/tools/call")
async def call_tool(
    payload: ToolCallRequest,
    request: Request,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
    x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
):
    if "upstream_url" in request.query_params:
        raise HTTPException(
            status_code=400,
            detail="Arbitrary upstream_url overrides are not allowed; use a registered server_id",
        )
    request_id = uuid4().hex
    arguments_hash = _call_hash(payload)
    agent = db.scalar(select(Agent).where(Agent.agent_id == payload.agent_id))
    if agent is None or not verify_agent_credential(agent, x_agent_token):
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=payload.agent_id,
            session_id=payload.session_id,
            server_id=payload.server_id,
            server=None,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason="Agent authentication failed",
            policy_version="agent-auth-v1",
        )
        db.commit()
        raise HTTPException(status_code=401, detail=result["reason"])
    if agent.status not in {"registered", "active"}:
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=payload.session_id,
            server_id=payload.server_id,
            server=None,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason="Agent is disabled",
            policy_version="agent-auth-v1",
        )
        db.commit()
        raise HTTPException(status_code=403, detail=result["reason"])

    session = db.scalar(select(AgentSession).where(AgentSession.session_id == payload.session_id))
    if session is not None and session.agent_id != agent.agent_id:
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=payload.session_id,
            server_id=payload.server_id,
            server=None,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason="Session belongs to a different agent",
            policy_version="session-auth-v1",
        )
        db.commit()
        return result
    if session is None:
        session = get_or_create_session(db, payload.session_id, agent.agent_id)
        db.flush()

    server = lock_upstream_server(db, payload.server_id)
    if server is None:
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=payload.session_id,
            server_id=payload.server_id,
            server=None,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason="Upstream server is not registered",
            policy_version="server-registry-v1",
        )
        db.commit()
        return result
    if server.status != "approved":
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=payload.session_id,
            server_id=server.server_id,
            server=server,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason=f"Upstream server status is {server.status}",
            policy_version="server-registry-v1",
        )
        db.commit()
        return result

    target: MCPServerTarget = target_from_server(server)
    try:
        discovered = await list_upstream_tools(target)
    except UpstreamSecurityError as exc:
        quarantine_upstream_server(db, server, str(exc))
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=session.session_id,
            server_id=server.server_id,
            server=server,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason=f"Upstream identity verification failed: {exc}",
            policy_version="upstream-identity-v1",
        )
        db.commit()
        return result
    except UpstreamUnavailableError as exc:
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=session.session_id,
            server_id=server.server_id,
            server=server,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason=f"Upstream unavailable: {exc}",
            policy_version="upstream-identity-v1",
        )
        db.commit()
        return result

    server.last_verification_timestamp = datetime.now(UTC)
    sync_discovered_tools(db, server, discovered, commit=False)
    discovered_tool = next(
        (tool for tool in discovered if tool["name"] == payload.tool_name), None
    )
    manifest_ok, manifest_reason = (
        verify_manifest(db, server, discovered_tool)
        if discovered_tool is not None
        else (False, "Tool is not registered on this upstream server")
    )
    current_manifest = db.scalar(
        select(ToolManifest).where(
            ToolManifest.server_id == server.server_id,
            ToolManifest.tool_name == payload.tool_name,
        )
    )
    current_manifest_hash = current_manifest.manifest_hash if current_manifest else None
    approval = None

    if not manifest_ok:
        policy = {
            "decision": "DENY",
            "reason": manifest_reason,
            "policy_version": "manifest-v2",
        }
    elif payload.tool_name not in set(agent.permissions or []):
        policy = {
            "decision": "DENY",
            "reason": "Agent lacks permission for this tool",
            "policy_version": "agent-permissions-v1",
        }
    elif payload.approval_id:
        approval = db.query(Approval).filter(Approval.approval_id == payload.approval_id).first()
        expires_at = None
        if approval is not None:
            expires_at = (
                approval.expires_at.replace(tzinfo=None)
                if approval.expires_at.tzinfo is not None
                else approval.expires_at
            )
        valid = (
            approval is not None
            and approval.status == "approved"
            and expires_at is not None
            and expires_at > datetime.now(UTC).replace(tzinfo=None, microsecond=0)
            and approval.call_hash == arguments_hash
            and approval.manifest_hash == current_manifest_hash
            and approval.upstream_server_id == server.server_id
            and approval.agent_id == agent.agent_id
            and approval.session_id == session.session_id
            and approval.tool_name == payload.tool_name
        )
        if not valid:
            policy = {
                "decision": "DENY",
                "reason": "Approval is missing, expired, mismatched, or not approved for this server",
                "policy_version": "approval-v2",
            }
        else:
            policy = {
                "decision": "ALLOW",
                "reason": "Approved operation matched the exact server-bound tool call",
                "policy_version": "approval-v2",
            }
    else:
        policy = await evaluate_policy({
            "agent": agent.agent_id,
            "agent_permissions": agent.permissions,
            "human_role": "administrator",
            "tool": payload.tool_name,
            "arguments": payload.arguments,
            "session": {"labels": session.labels, "security_level": session.security_level},
        })

    if policy["decision"] == "REQUIRE_APPROVAL":
        approval = Approval(
            approval_id=uuid4().hex,
            agent_id=agent.agent_id,
            session_id=session.session_id,
            tool_name=payload.tool_name,
            arguments=payload.arguments,
            reason=policy["reason"],
            status="pending",
            expires_at=datetime.now(UTC) + timedelta(minutes=settings.approval_minutes),
            call_hash=arguments_hash,
            manifest_hash=current_manifest_hash or "",
            upstream_server_id=server.server_id,
        )
        db.add(approval)
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=session.session_id,
            server_id=server.server_id,
            server=server,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="REQUIRE_APPROVAL",
            reason=policy["reason"],
            policy_version=policy["policy_version"],
            manifest_hash=current_manifest_hash,
            response_metadata={"approval_id": approval.approval_id},
        )
        result["approval_id"] = approval.approval_id
    elif policy["decision"] != "ALLOW":
        result = _record_decision(
            db,
            request_id=request_id,
            agent_id=agent.agent_id,
            session_id=session.session_id,
            server_id=server.server_id,
            server=server,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision="DENY",
            reason=policy["reason"],
            policy_version=policy["policy_version"],
            manifest_hash=current_manifest_hash,
        )
    else:
        try:
            result = await call_upstream_tool(
                target,
                payload.tool_name,
                payload.arguments,
            )
        except UpstreamSecurityError as exc:
            quarantine_upstream_server(db, server, str(exc))
            result = {
                "request_id": request_id,
                "decision": "DENY",
                "reason": f"Upstream identity verification failed: {exc}",
                "latency_ms": 0.0,
                "response_metadata": {},
                "policy_version": "upstream-identity-v1",
            }
        except UpstreamUnavailableError as exc:
            result = {
                "request_id": request_id,
                "decision": "DENY",
                "reason": f"Upstream unavailable: {exc}",
                "latency_ms": 0.0,
                "response_metadata": {},
                "policy_version": "upstream-v1",
            }
        else:
            result["policy_version"] = policy["policy_version"]
            if approval is not None and approval.status == "approved":
                approval.status = "consumed"
                approval.decided_at = approval.decided_at or datetime.now(UTC)
            if payload.tool_name == "private_lookup":
                add_labels(db, session, ["PRIVATE", "SENSITIVE"])
            elif payload.tool_name == "external_send":
                add_labels(db, session, ["UNTRUSTED"])
        upstream_content = result.get("content")
        recorded_result = _record_decision(
            db,
            request_id=result.get("request_id", request_id),
            agent_id=agent.agent_id,
            session_id=session.session_id,
            server_id=server.server_id,
            server=server,
            tool_name=payload.tool_name,
            arguments_hash=arguments_hash,
            decision=result["decision"],
            reason=result["reason"],
            policy_version=result.get("policy_version", policy["policy_version"]),
            latency_ms=result.get("latency_ms", 0.0),
            response_metadata=result.get("response_metadata", {}),
            manifest_hash=current_manifest_hash,
        )
        if upstream_content is not None:
            recorded_result["content"] = upstream_content
        result = recorded_result

    agent.last_seen_at = datetime.now(UTC)
    agent.status = "active"
    db.commit()
    return result
