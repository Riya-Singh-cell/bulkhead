from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.session import AgentSession
from app.models.tool_call import ToolCall
from app.services.taint_service import add_labels, get_or_create_session

router = APIRouter(prefix="/sessions", tags=["sessions"])


class LabelRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    labels: list[str] = Field(min_length=1)


@router.get("")
def list_sessions(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    return db.query(AgentSession).order_by(AgentSession.updated_at.desc()).all()


@router.get("/{session_id}")
def get_session(
    session_id: str,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    session = db.query(AgentSession).filter(AgentSession.session_id == session_id).first()
    if session is None:
        raise HTTPException(status_code=404, detail="Session not found")
    calls = db.query(ToolCall).filter(ToolCall.session_id == session_id).order_by(ToolCall.created_at.asc()).all()
    return {
        "session": session,
        "labels": session.labels,
        "security_level": session.security_level,
        "tool_calls": [
            {
                "request_id": call.request_id,
                "agent_id": call.agent_id,
                "tool_name": call.tool_name,
                "policy_decision": call.policy_decision,
                "policy_reason": call.policy_reason,
                "policy_version": call.policy_version,
                "arguments_hash": call.arguments_hash,
                "latency_ms": call.latency_ms,
                "created_at": call.created_at,
            }
            for call in calls
        ],
    }


@router.post("/{session_id}/labels")
def label_session(
    session_id: str,
    payload: LabelRequest,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    allowed = {"PUBLIC", "PRIVATE", "UNTRUSTED", "SENSITIVE"}
    unknown = set(payload.labels) - allowed
    if unknown:
        raise HTTPException(status_code=422, detail=f"Invalid labels: {sorted(unknown)}")
    session = get_or_create_session(db, session_id, payload.agent_id)
    add_labels(db, session, payload.labels)
    db.commit()
    db.refresh(session)
    return session
