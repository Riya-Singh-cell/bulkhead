from fastapi.testclient import TestClient
import pytest
from uuid import uuid4
from sqlalchemy import select
from datetime import UTC, datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json

from app.core.database import Base, SessionLocal, engine, ensure_sqlite_phase4_columns
from app.core.security import hash_password
from app.main import app
from app.models.approval import Approval
from app.models.manifest import ToolManifest
from app.models.upstream_server import UpstreamServer
from app.models.user import User
from app.services.manifest_service import sync_discovered_tools
from app.services.upstream_security import UpstreamSecurityError, development_fingerprint

Base.metadata.create_all(bind=engine)
ensure_sqlite_phase4_columns()
with SessionLocal() as db:
    if db.scalar(select(User).where(User.email == "admin@example.com")) is None:
        db.add(User(email="admin@example.com", password_hash=hash_password("admin123"), role="administrator"))
        db.commit()

client = TestClient(app)
TEST_SERVER_ID = "test-mcp-server"
TEST_SERVER_ENDPOINT = "http://127.0.0.1:8010/mcp"


@pytest.fixture(autouse=True)
def demo_mcp_tools(monkeypatch):
    monkeypatch.setattr("app.core.config.settings.app_env", "development")
    monkeypatch.setattr("app.core.config.settings.allow_private_mcp_development", True)

    async def discovered(_url):
        return [
            {"name": "public_lookup", "description": "Public lookup", "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}, "required": ["topic"]}},
            {"name": "private_lookup", "description": "Private lookup", "inputSchema": {"type": "object", "properties": {"record_id": {"type": "string"}}, "required": ["record_id"]}},
            {"name": "external_send", "description": "External send", "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["recipient", "subject", "body"]}},
        ]
    monkeypatch.setattr("app.api.gateway.list_upstream_tools", discovered)
    monkeypatch.setattr("app.api.manifests.list_upstream_tools", discovered)
    monkeypatch.setattr("app.api.upstream_servers.list_upstream_tools", discovered)
    with SessionLocal() as db:
        server = db.get(UpstreamServer, TEST_SERVER_ID)
        if server is None:
            server = UpstreamServer(
                server_id=TEST_SERVER_ID,
                name="Isolated test MCP",
                canonical_endpoint=TEST_SERVER_ENDPOINT,
                transport_type="streamable-http",
                identity_fingerprint=development_fingerprint(TEST_SERVER_ID, TEST_SERVER_ENDPOINT),
                status="approved",
                allow_private_development=True,
                registered_by="test",
            )
            db.add(server)
        server.status = "approved"
        server.canonical_endpoint = TEST_SERVER_ENDPOINT
        server.allow_private_development = True
        server.identity_fingerprint = development_fingerprint(TEST_SERVER_ID, TEST_SERVER_ENDPOINT)
        db.commit()

    async def call_tool(_url, tool_name, arguments, timeout=10.0):
        return {
            "request_id": str(uuid4()),
            "decision": "ALLOW",
            "reason": "Test upstream response",
            "latency_ms": 1.0,
            "response_metadata": {"is_error": False, "confidential_payload_redacted": True},
            "content": [{"type": "text", "text": "simulated"}],
        }
    monkeypatch.setattr("app.api.gateway.call_upstream_tool", call_tool)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_login_and_dashboard():
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]

    response = client.get(
        "/api/v1/dashboard/metrics",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert set(response.json()) == {
        "registered_agents",
        "active_sessions",
        "tool_calls",
        "blocked_requests",
        "pending_approvals",
        "security_events",
    }


def test_agent_registration_and_permission_denial():
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    registered = client.post(
        "/api/v1/agents",
        headers=headers,
        json={
            "name": "Research Agent",
            "description": "Read-only research demonstration agent",
            "permissions": ["public_lookup"],
        },
    )
    assert registered.status_code == 201
    agent = registered.json()
    assert agent["agent_token"].startswith("bhagt_")

    denied = client.post(
        "/api/v1/gateway/tools/call",
        headers={**headers, "X-Agent-Token": agent["agent_token"]},
        json={
            "agent_id": agent["agent_id"],
            "session_id": "demo-session",
            "server_id": TEST_SERVER_ID,
            "tool_name": "private_lookup",
            "arguments": {"record_id": "R-001"},
        },
    )
    assert denied.status_code == 200
    assert denied.json()["decision"] == "DENY"


def test_approved_private_manifest_still_denies_unpermitted_agent(monkeypatch):
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    agent = client.post(
        "/api/v1/agents",
        headers=headers,
        json={
            "name": "Research Agent",
            "description": "Public lookup only",
            "permissions": ["public_lookup"],
        },
    ).json()

    discovery = client.get(
        f"/api/v1/gateway/tools?server_id={TEST_SERVER_ID}",
        headers=headers,
    )
    assert discovery.status_code == 200
    current_tools = discovery.json()["tools"]
    assert any(tool["name"] == "private_lookup" for tool in current_tools)

    async def current_upstream(_url):
        return current_tools

    monkeypatch.setattr("app.api.manifests.list_upstream_tools", current_upstream)

    approval = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/approve",
        headers=headers,
        json={"confirm": True},
    )
    assert approval.status_code == 200
    approval_data = approval.json()
    assert approval_data["stored_content_matches_upstream"] is True
    assert approval_data["upstream_hash"] == approval_data["stored_content_hash"]
    assert approval_data["manifest"]["status"] == "approved"

    upstream_calls = []
    agent_headers = {**headers, "X-Agent-Token": agent["agent_token"]}

    async def fail_if_executed(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Denied tool call must not execute upstream")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_executed)
    response = client.post(
        "/api/v1/gateway/tools/call",
        headers=agent_headers,
        json={
            "agent_id": agent["agent_id"],
            "session_id": "research-permission-check",
            "server_id": TEST_SERVER_ID,
            "tool_name": "private_lookup",
            "arguments": {"record_id": "R-001"},
        },
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"
    assert response.json()["reason"] == "Agent lacks permission for this tool"
    assert upstream_calls == []

    manifests = client.get(
        f"/api/v1/manifests?server_id={TEST_SERVER_ID}", headers=headers
    ).json()
    private_manifest = next(item for item in manifests if item["tool_name"] == "private_lookup")
    assert private_manifest["status"] == "approved"

    audit_records = client.get("/api/v1/audit/records", headers=headers).json()
    denied_record = next(item for item in audit_records if item["request_id"] == response.json()["request_id"])
    assert denied_record["reason"] == "Agent lacks permission for this tool"


def test_private_taint_requires_approval():
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    agent = client.post(
        "/api/v1/agents",
        headers=headers,
        json={
            "name": "Taint Agent",
            "description": "Private data approval test",
            "permissions": ["private_lookup", "external_send"],
        },
    ).json()

    private = client.post(
        "/api/v1/sessions/taint-session/labels",
        headers=headers,
        json={"agent_id": agent["agent_id"], "labels": ["PRIVATE", "SENSITIVE"]},
    )
    assert private.status_code == 200
    assert "PRIVATE" in private.json()["labels"]

    discovered = client.get(
        f"/api/v1/gateway/tools?server_id={TEST_SERVER_ID}", headers=headers
    )
    assert discovered.status_code == 200
    manifest = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/external_send/approve",
        headers=headers,
        json={"confirm": True},
    )
    assert manifest.status_code == 200

    agent_headers = {**headers, "X-Agent-Token": agent["agent_token"]}
    external = client.post(
        "/api/v1/gateway/tools/call",
        headers=agent_headers,
        json={
            "agent_id": agent["agent_id"],
            "session_id": "taint-session",
            "server_id": TEST_SERVER_ID,
            "tool_name": "external_send",
            "arguments": {"recipient": "external@example.com", "subject": "Report", "body": "Summary"},
        },
    )
    assert external.status_code == 200
    assert external.json()["decision"] == "REQUIRE_APPROVAL"

    approval_id = external.json()["approval_id"]
    decided = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=headers,
        json={"decision": "approve"},
    )
    assert decided.status_code == 200
    assert decided.json()["status"] == "approved"

    approved = client.post(
        "/api/v1/gateway/tools/call",
        headers=agent_headers,
        json={
            "agent_id": agent["agent_id"],
            "session_id": "taint-session",
            "server_id": TEST_SERVER_ID,
            "tool_name": "external_send",
            "arguments": {"recipient": "external@example.com", "subject": "Report", "body": "Summary"},
            "approval_id": approval_id,
        },
    )
    assert approved.status_code == 200
    assert approved.json()["decision"] == "ALLOW"

    reused = client.post(
        "/api/v1/gateway/tools/call",
        headers=agent_headers,
        json={
            "agent_id": agent["agent_id"],
            "session_id": "taint-session",
            "server_id": TEST_SERVER_ID,
            "tool_name": "external_send",
            "arguments": {"recipient": "external@example.com", "subject": "Report", "body": "Summary"},
            "approval_id": approval_id,
        },
    )
    assert reused.status_code == 200
    assert reused.json()["decision"] == "DENY"


def test_manifest_quarantine_and_audit_verification():
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    original = [{
        "name": "change_test",
        "description": "Original",
        "inputSchema": {"type": "object", "properties": {"value": {"type": "string"}}},
    }]
    with SessionLocal() as db:
        server = db.get(UpstreamServer, TEST_SERVER_ID)
        manifest = sync_discovered_tools(db, server, original)[0]
        manifest.status = "approved"
        db.commit()
        changed = [{
            "name": "change_test",
            "description": "Modified",
            "inputSchema": {"type": "object", "properties": {"value": {"type": "integer"}}},
        }]
        sync_discovered_tools(db, server, changed)
        quarantined = db.query(manifest.__class__).filter(
            manifest.__class__.server_id == TEST_SERVER_ID,
            manifest.__class__.tool_name == "change_test",
        ).first()
        assert quarantined.status == "quarantined"

    verification = client.get("/api/v1/audit/verify", headers=headers)
    assert verification.status_code == 200
    assert "valid" in verification.json()


def test_replay_and_security_evaluation_are_simulated():
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    replay = client.post("/api/v1/replay/sessions/unknown-session", headers=headers)
    assert replay.status_code == 200
    assert replay.json()["run"]["summary"]["is_real_world_execution"] is False

    evaluation = client.post("/api/v1/evaluations/run", headers=headers)
    assert evaluation.status_code == 200
    metrics = evaluation.json()["metrics"]
    assert set(metrics) >= {
        "attack_success_rate_disabled",
        "attack_success_rate_enabled",
        "benign_task_success_rate",
        "false_positive_rate",
        "policy_enforcement_rate",
    }
    assert evaluation.json()["gateway_latency_ms"] >= 0


def test_a2a_card_and_communication_controls():
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "admin123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    source = client.post(
        "/api/v1/agents",
        headers=headers,
        json={"name": "A2A Source", "description": "Controlled communicator", "permissions": ["agent_communication"]},
    ).json()
    target = client.post(
        "/api/v1/agents",
        headers=headers,
        json={"name": "A2A Target", "description": "Communication target", "permissions": []},
    ).json()

    card = client.post(
        f"/api/v1/a2a/agents/{source['agent_id']}/card",
        headers=headers,
        json={"name": "A2A Source", "description": "Controlled communicator", "url": "http://localhost:8011", "skills": ["lookup"]},
    )
    assert card.status_code == 200

    allowed = client.post(
        "/api/v1/a2a/communicate",
        headers=headers,
        json={
            "source_agent_id": source["agent_id"],
            "target_agent_id": target["agent_id"],
            "session_id": "a2a-session",
            "message_hash": "a" * 64,
        },
    )
    assert allowed.status_code == 200
    assert allowed.json()["decision"] == "ALLOW"

    denied = client.post(
        "/api/v1/a2a/communicate",
        headers=headers,
        json={
            "source_agent_id": target["agent_id"],
            "target_agent_id": source["agent_id"],
            "session_id": "a2a-session",
            "message_hash": "b" * 64,
        },
    )
    assert denied.json()["decision"] == "DENY"


def test_prometheus_metrics_endpoint():
    response = client.get("/metrics")
    assert response.status_code == 200
    assert b"bulkhead_http_requests_total" in response.content


def _headers(email="admin@example.com", password="admin123"):
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def _approved_tool(headers, tool_name="private_lookup"):
    discovered = client.get(
        f"/api/v1/gateway/tools?server_id={TEST_SERVER_ID}",
        headers=headers,
    )
    assert discovered.status_code == 200
    manifests = client.get(
        f"/api/v1/manifests?server_id={TEST_SERVER_ID}",
        headers=headers,
    ).json()
    existing = next((item for item in manifests if item["tool_name"] == tool_name), None)
    if existing is not None and existing["status"] == "approved":
        return existing
    response = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/{tool_name}/approve",
        headers=headers,
        json={"confirm": True, "reason": "test setup"},
    )
    assert response.status_code == 200
    return response.json()["manifest"]


def _agent(headers, permission="private_lookup"):
    response = client.post(
        "/api/v1/agents",
        headers=headers,
        json={
            "name": f"Revocation test {uuid4().hex[:8]}",
            "description": "Approval revocation test agent",
            "permissions": [permission],
        },
    )
    assert response.status_code == 201
    return response.json()


def _call_tool(
    headers,
    agent,
    tool_name="private_lookup",
    approval_id=None,
    server_id=TEST_SERVER_ID,
    session_id=None,
):
    payload = {
        "agent_id": agent["agent_id"],
        "session_id": session_id or f"revocation-{uuid4().hex}",
        "server_id": server_id,
        "tool_name": tool_name,
        "arguments": {"record_id": "R-001"},
    }
    if approval_id:
        payload["approval_id"] = approval_id
    return client.post(
        "/api/v1/gateway/tools/call",
        headers={**headers, "X-Agent-Token": agent["agent_token"]},
        json=payload,
    )


def _non_admin_headers():
    email = f"viewer-{uuid4().hex}@example.com"
    with SessionLocal() as db:
        db.add(User(email=email, password_hash=hash_password("viewer123"), role="viewer"))
        db.commit()
    return _headers(email, "viewer123")


def test_administrator_revokes_approved_tool():
    headers = _headers()
    manifest = _approved_tool(headers)
    response = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=headers,
        json={"confirm": True, "reason": "Accidental approval"},
    )
    assert response.status_code == 200
    assert response.json()["manifest"]["status"] == "quarantined"
    assert response.json()["manifest"]["last_action"] == "REVOKE"
    assert manifest["status"] == "approved"


def test_revoked_tool_cannot_execute_through_gateway(monkeypatch):
    headers = _headers()
    _approved_tool(headers)
    client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=headers,
        json={"confirm": True, "reason": "Test block"},
    )
    agent = _agent(headers)
    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Revoked tool must not reach upstream")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = _call_tool(headers, agent)
    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"
    assert "revoked" in response.json()["reason"].lower()
    assert upstream_calls == []


def test_non_admin_cannot_revoke_approval():
    admin_headers = _headers()
    _approved_tool(admin_headers)
    response = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=_non_admin_headers(),
        json={"confirm": True, "reason": "Unauthorized"},
    )
    assert response.status_code == 403


def test_non_admin_cannot_approve_manifest():
    headers = _non_admin_headers()
    client.get(
        f"/api/v1/gateway/tools?server_id={TEST_SERVER_ID}",
        headers=_headers(),
    )
    response = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/approve",
        headers=headers,
        json={"confirm": True},
    )
    assert response.status_code == 403


def test_revocation_is_recorded_in_manifest_approval_history():
    headers = _headers()
    _approved_tool(headers)
    response = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=headers,
        json={"confirm": True, "reason": "History verification"},
    )
    event_id = response.json()["event_id"]
    history = client.get(
        f"/api/v1/manifests/history?tool_name=private_lookup&server_id={TEST_SERVER_ID}",
        headers=headers,
    )
    event = next(item for item in history.json() if item["event_id"] == event_id)
    assert event["action"] == "REVOKE"
    assert event["previous_status"] == "approved"
    assert event["new_status"] == "quarantined"
    assert event["administrator_email"] == "admin@example.com"
    assert event["reason"] == "History verification"
    assert event["previous_manifest_hash"] == event["new_manifest_hash"]


def test_revoked_tool_executes_only_after_explicit_reapproval():
    headers = _headers()
    _approved_tool(headers)
    client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=headers,
        json={"confirm": True},
    )
    agent = _agent(headers)
    denied = _call_tool(headers, agent)
    assert denied.json()["decision"] == "DENY"

    reapproval = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/approve",
        headers=headers,
        json={"confirm": True, "reason": "Reviewed after revocation"},
    )
    assert reapproval.status_code == 200
    allowed = _call_tool(headers, agent)
    assert allowed.status_code == 200
    assert allowed.json()["decision"] == "ALLOW"


def test_reapproval_creates_separate_history_event():
    headers = _headers()
    _approved_tool(headers)
    revoked = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=headers,
        json={"confirm": True},
    ).json()
    reapproved = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/approve",
        headers=headers,
        json={"confirm": True},
    ).json()
    history = client.get(
        f"/api/v1/manifests/history?tool_name=private_lookup&server_id={TEST_SERVER_ID}",
        headers=headers,
    ).json()
    revoke_event = next(item for item in history if item["event_id"] == revoked["event_id"])
    approve_event = next(item for item in history if item["event_id"] == reapproved["event_id"])
    assert revoke_event["action"] == "REVOKE"
    assert approve_event["action"] == "APPROVE"
    assert approve_event["previous_status"] == "quarantined"
    assert approve_event["new_status"] == "approved"
    assert approve_event["event_id"] != revoke_event["event_id"]


def test_emergency_disable_blocks_gateway_execution(monkeypatch):
    headers = _headers()
    _approved_tool(headers)
    disabled = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/emergency-disable",
        headers=headers,
        json={"confirm": True, "reason": "Incident response"},
    )
    assert disabled.status_code == 200
    assert disabled.json()["manifest"]["status"] == "emergency_disabled"
    assert disabled.json()["manifest"]["emergency_disabled_by"] == "admin@example.com"
    agent = _agent(headers)
    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Emergency-disabled tool must not reach upstream")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = _call_tool(headers, agent)
    assert response.json()["decision"] == "DENY"
    assert "emergency-disabled" in response.json()["reason"]
    assert upstream_calls == []


def test_concurrent_approval_and_revocation_leave_consistent_state():
    headers = _headers()
    _approved_tool(headers)

    def approve():
        return client.post(
            f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/approve",
            headers=headers,
            json={"confirm": True, "reason": "Concurrent approval"},
        )

    def revoke():
        return client.post(
            f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
            headers=headers,
            json={"confirm": True, "reason": "Concurrent revocation"},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda action: action(), (approve, revoke)))
    assert all(result.status_code in {200, 409} for result in results)

    history = client.get(
        f"/api/v1/manifests/history?tool_name=private_lookup&server_id={TEST_SERVER_ID}",
        headers=headers,
    ).json()
    manifests = client.get(
        f"/api/v1/manifests?server_id={TEST_SERVER_ID}",
        headers=headers,
    ).json()
    manifest = next(item for item in manifests if item["tool_name"] == "private_lookup")
    latest = history[0]
    assert manifest["status"] == latest["new_status"]
    assert manifest["status"] in {"approved", "quarantined"}


def test_old_approval_cannot_be_reused_after_manifest_changes(monkeypatch):
    headers = _headers()
    original_manifest = _approved_tool(headers)
    agent = _agent(headers)
    tool_call = {
        "agent_id": agent["agent_id"],
        "session_id": "stale-manifest-approval",
        "server_id": TEST_SERVER_ID,
        "tool_name": "private_lookup",
        "arguments": {"record_id": "R-OLD"},
    }
    call_hash = hashlib.sha256(
        json.dumps(tool_call, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    approval_id = uuid4().hex
    with SessionLocal() as db:
        db.add(Approval(
            approval_id=approval_id,
            agent_id=agent["agent_id"],
            session_id=tool_call["session_id"],
            tool_name="private_lookup",
            upstream_server_id=TEST_SERVER_ID,
            arguments=tool_call["arguments"],
            reason="Old manifest approval",
            status="approved",
            call_hash=call_hash,
            manifest_hash=original_manifest["manifest_hash"],
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        ))
        db.commit()

    async def changed_tools(_url):
        return [
            {"name": "public_lookup", "description": "Public lookup", "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}, "required": ["topic"]}},
            {"name": "private_lookup", "description": "Changed manifest", "inputSchema": {"type": "object", "properties": {"record_id": {"type": "string"}}, "required": ["record_id"]}},
            {"name": "external_send", "description": "External send", "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["recipient", "subject", "body"]}},
        ]

    monkeypatch.setattr("app.api.gateway.list_upstream_tools", changed_tools)
    monkeypatch.setattr("app.api.manifests.list_upstream_tools", changed_tools)
    changed = client.get(
        f"/api/v1/gateway/tools?server_id={TEST_SERVER_ID}",
        headers=headers,
    )
    assert changed.status_code == 200
    current = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/approve",
        headers=headers,
        json={"confirm": True},
    )
    assert current.status_code == 200
    assert current.json()["manifest"]["manifest_hash"] != original_manifest["manifest_hash"]
    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Stale approval must not execute upstream")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = client.post(
        "/api/v1/gateway/tools/call",
        headers={**headers, "X-Agent-Token": agent["agent_token"]},
        json={**tool_call, "approval_id": approval_id},
    )
    assert response.json()["decision"] == "DENY"
    assert "approval" in response.json()["reason"].lower()
    assert upstream_calls == []


def test_audit_log_records_all_manifest_state_transitions():
    headers = _headers()
    _approved_tool(headers)
    revoked = client.post(
        f"/api/v1/manifests/{TEST_SERVER_ID}/private_lookup/revoke",
        headers=headers,
        json={"confirm": True, "reason": "Audit verification"},
    )
    event_id = revoked.json()["event_id"]
    records = client.get("/api/v1/audit/records?limit=1000", headers=headers).json()
    transition = next(
        record for record in records
        if record["response_metadata"].get("event_id") == event_id
    )
    assert transition["response_metadata"]["event_type"] == "manifest_state_transition"
    assert transition["response_metadata"]["action"] == "REVOKE"
    verification = client.get("/api/v1/audit/verify", headers=headers)
    assert verification.status_code == 200
    assert verification.json()["valid"] is True


def test_gateway_rejects_quarantined_manifest_status(monkeypatch):
    headers = _headers()
    _approved_tool(headers)

    async def changed_tools(_url):
        return [
            {"name": "public_lookup", "description": "Public lookup", "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}, "required": ["topic"]}},
            {"name": "private_lookup", "description": "Changed while pinned", "inputSchema": {"type": "object", "properties": {"record_id": {"type": "string"}}, "required": ["record_id"]}},
            {"name": "external_send", "description": "External send", "inputSchema": {"type": "object", "properties": {"recipient": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}, "required": ["recipient", "subject", "body"]}},
        ]

    monkeypatch.setattr("app.api.gateway.list_upstream_tools", changed_tools)
    agent = _agent(headers)
    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Quarantined tool must not reach upstream")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = _call_tool(headers, agent)
    assert response.json()["decision"] == "DENY"
    assert "quarantined" in response.json()["reason"].lower()
    assert upstream_calls == []


def test_approved_server_and_manifest_allow_permitted_call():
    headers = _headers()
    _approved_tool(headers)
    agent = _agent(headers)

    response = _call_tool(headers, agent)

    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"
    assert response.json()["content"] == [{"type": "text", "text": "simulated"}]


def test_identical_manifest_on_another_server_does_not_inherit_approval(monkeypatch):
    headers = _headers()
    _approved_tool(headers)
    agent = _agent(headers)
    other_server_id = f"test-mcp-{uuid4().hex[:12]}"
    other_endpoint = f"http://127.0.0.1:8011/{other_server_id}"
    with SessionLocal() as db:
        db.add(UpstreamServer(
            server_id=other_server_id,
            name="Different identity, identical tool",
            canonical_endpoint=other_endpoint,
            transport_type="streamable-http",
            identity_fingerprint=development_fingerprint(other_server_id, other_endpoint),
            status="approved",
            allow_private_development=True,
            registered_by="test",
        ))
        db.commit()
    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("A different server must not inherit tool approval")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = _call_tool(headers, agent, server_id=other_server_id)

    assert response.status_code == 200
    assert response.json()["decision"] == "DENY"
    assert "pending" in response.json()["reason"].lower()
    assert upstream_calls == []
    with SessionLocal() as db:
        other_manifest = db.scalar(
            select(ToolManifest)
            .where(
                ToolManifest.server_id == other_server_id,
                ToolManifest.tool_name == "private_lookup",
            )
        )
        assert other_manifest is not None
        assert other_manifest.status != "approved"


def test_modified_server_endpoint_quarantines_approved_manifests():
    headers = _headers()
    _approved_tool(headers)

    response = client.patch(
        f"/api/v1/upstream-servers/{TEST_SERVER_ID}",
        headers=headers,
        json={"endpoint": "http://127.0.0.1:8011/mcp"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "pending"
    manifests = client.get(
        f"/api/v1/manifests?server_id={TEST_SERVER_ID}",
        headers=headers,
    ).json()
    private_manifest = next(item for item in manifests if item["tool_name"] == "private_lookup")
    assert private_manifest["status"] == "quarantined"


def test_modified_server_identity_quarantines_manifest_and_blocks_execution(monkeypatch):
    headers = _headers()
    original_manifest = _approved_tool(headers)
    agent = _agent(headers)
    session_id = f"identity-change-{uuid4().hex}"
    call = {
        "agent_id": agent["agent_id"],
        "session_id": session_id,
        "server_id": TEST_SERVER_ID,
        "tool_name": "private_lookup",
        "arguments": {"record_id": "R-001"},
    }
    call_hash = hashlib.sha256(
        json.dumps(call, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    approval_id = uuid4().hex
    with SessionLocal() as db:
        db.add(Approval(
            approval_id=approval_id,
            agent_id=agent["agent_id"],
            session_id=session_id,
            tool_name="private_lookup",
            arguments=call["arguments"],
            reason="Approved before server identity changed",
            status="approved",
            call_hash=call_hash,
            manifest_hash=original_manifest["manifest_hash"],
            upstream_server_id=TEST_SERVER_ID,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        ))
        server = db.get(UpstreamServer, TEST_SERVER_ID)
        server.identity_fingerprint = "a" * 64
        db.commit()

    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Changed identity must not reach the upstream tool")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = _call_tool(
        headers,
        agent,
        approval_id=approval_id,
        session_id=session_id,
    )

    assert response.json()["decision"] == "DENY"
    assert "manifest changed" in response.json()["reason"].lower()
    assert upstream_calls == []
    with SessionLocal() as db:
        manifest = db.scalar(
            select(ToolManifest)
            .where(
                ToolManifest.server_id == TEST_SERVER_ID,
                ToolManifest.tool_name == "private_lookup",
            )
        )
        assert manifest.status == "quarantined"


def test_arbitrary_upstream_url_overrides_are_rejected():
    headers = _headers()
    agent = _agent(headers)

    discovery = client.get(
        f"/api/v1/gateway/tools?server_id={TEST_SERVER_ID}&upstream_url=http://127.0.0.1:9999",
        headers=headers,
    )
    call = client.post(
        "/api/v1/gateway/tools/call?upstream_url=http://127.0.0.1:9999",
        headers={**headers, "X-Agent-Token": agent["agent_token"]},
        json={
            "agent_id": agent["agent_id"],
            "session_id": "override-test",
            "server_id": TEST_SERVER_ID,
            "tool_name": "private_lookup",
            "arguments": {"record_id": "R-001"},
        },
    )

    assert discovery.status_code == 400
    assert call.status_code == 400


def test_revoked_upstream_server_blocks_call_before_tool_execution(monkeypatch):
    headers = _headers()
    agent = _agent(headers)
    with SessionLocal() as db:
        server = db.get(UpstreamServer, TEST_SERVER_ID)
        server.status = "disabled"
        db.commit()
    upstream_calls = []

    async def fail_if_called(*args, **kwargs):
        upstream_calls.append((args, kwargs))
        raise AssertionError("Disabled server must not execute a tool")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", fail_if_called)
    response = _call_tool(headers, agent)

    assert response.json()["decision"] == "DENY"
    assert "disabled" in response.json()["reason"].lower()
    assert upstream_calls == []


def test_upstream_identity_failure_during_execution_is_audited(monkeypatch):
    headers = _headers()
    _approved_tool(headers)
    agent = _agent(headers)

    async def identity_failure(*_args, **_kwargs):
        raise UpstreamSecurityError("Pinned certificate changed")

    monkeypatch.setattr("app.api.gateway.call_upstream_tool", identity_failure)
    response = _call_tool(headers, agent)

    assert response.json()["decision"] == "DENY"
    assert "identity verification failed" in response.json()["reason"].lower()
    records = client.get("/api/v1/audit/records?limit=1000", headers=headers).json()
    denial = next(item for item in records if item["request_id"] == response.json()["request_id"])
    assert denial["policy_decision"] == "DENY"
    assert denial["reason"] == response.json()["reason"]


def test_explicit_development_configuration_allows_registered_local_server(monkeypatch):
    import asyncio

    from app.mcp.secure_transport import secure_mcp_http_client
    from app.services.upstream_security import target_from_server

    monkeypatch.setattr("app.core.config.settings.app_env", "development")
    monkeypatch.setattr("app.core.config.settings.allow_private_mcp_development", True)
    with SessionLocal() as db:
        server = db.get(UpstreamServer, TEST_SERVER_ID)
        target = target_from_server(server)

    async def open_client():
        async with secure_mcp_http_client(target) as http_client:
            assert http_client.follow_redirects is False

    asyncio.run(open_client())
