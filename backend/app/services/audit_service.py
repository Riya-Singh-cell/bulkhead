import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.audit import AuditChainHead, AuditRecord


def ensure_audit_chain_head(db: Session) -> None:
    head = db.get(AuditChainHead, 1)
    if head is not None:
        return
    tail = db.scalar(select(AuditRecord).order_by(AuditRecord.sequence.desc()).limit(1))
    db.add(AuditChainHead(
        id=1,
        sequence=0 if tail is None else tail.sequence,
        record_hash="0" * 64 if tail is None else tail.record_hash,
    ))
    db.flush()


def append_audit_record(db: Session, payload: dict) -> AuditRecord:
    ensure_audit_chain_head(db)
    db.execute(
        update(AuditChainHead)
        .where(AuditChainHead.id == 1)
        .values(sequence=AuditChainHead.sequence)
    )
    head = db.scalar(
        select(AuditChainHead)
        .where(AuditChainHead.id == 1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if head is None:
        raise RuntimeError("Audit chain head is missing")
    sequence = head.sequence + 1
    previous_hash = head.record_hash
    record = {
        "sequence": sequence,
        "request_id": payload.get("request_id", payload.get("event_id", "")),
        "agent_id": payload.get("agent_id", payload.get("administrator_id", "")),
        "session_id": payload.get("session_id", ""),
        "tool_name": payload.get("tool_name", ""),
        "arguments_hash": payload.get(
            "arguments_hash",
            payload.get("new_manifest_hash", "0" * 64),
        ),
        "policy_decision": payload.get("policy_decision", payload.get("action", "UNKNOWN")),
        "reason": payload.get("reason", ""),
        "execution_latency_ms": payload.get("execution_latency_ms", 0.0),
        "policy_version": payload.get("policy_version", "manifest-approval-v1"),
        "response_metadata": payload.get("response_metadata", payload),
        "previous_hash": previous_hash,
        "upstream_server_id": payload.get("upstream_server_id"),
        "approved_server_fingerprint": payload.get("approved_server_fingerprint"),
        "requested_endpoint": payload.get("requested_endpoint"),
        "manifest_hash": payload.get("manifest_hash"),
        "record_version": 2,
    }
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    record_hash = hashlib.sha256(canonical.encode()).hexdigest()
    audit = AuditRecord(**record, record_hash=record_hash, created_at=datetime.now(UTC))
    db.add(audit)
    head.sequence = sequence
    head.record_hash = record_hash
    db.flush()
    return audit


def verify_audit_chain(db: Session) -> dict:
    records = list(db.scalars(select(AuditRecord).order_by(AuditRecord.sequence.asc())))
    previous_hash = "0" * 64
    invalid = []
    for record in records:
        record_data = {
            "sequence": record.sequence,
            "request_id": record.request_id,
            "agent_id": record.agent_id,
            "session_id": record.session_id,
            "tool_name": record.tool_name,
            "arguments_hash": record.arguments_hash,
            "policy_decision": record.policy_decision,
            "reason": record.reason,
            "execution_latency_ms": record.execution_latency_ms,
            "policy_version": record.policy_version,
            "response_metadata": record.response_metadata,
            "previous_hash": record.previous_hash,
        }
        if record.record_version >= 2:
            record_data.update({
                "upstream_server_id": record.upstream_server_id,
                "approved_server_fingerprint": record.approved_server_fingerprint,
                "requested_endpoint": record.requested_endpoint,
                "manifest_hash": record.manifest_hash,
                "record_version": record.record_version,
            })
        expected = hashlib.sha256(
            json.dumps(record_data, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
        if record.previous_hash != previous_hash or record.record_hash != expected:
            invalid.append(record.sequence)
        previous_hash = record.record_hash
    return {"valid": not invalid, "record_count": len(records), "invalid_sequences": invalid}
