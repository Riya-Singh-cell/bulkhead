from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.a2a import AgentCard, AgentCommunication
from app.models.agent import Agent

router = APIRouter(prefix="/a2a", tags=["a2a"])


class AgentCardRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    url: str = Field(max_length=500)
    skills: list[str] = Field(default_factory=list)


class CommunicationRequest(BaseModel):
    source_agent_id: str = Field(min_length=1, max_length=64)
    target_agent_id: str = Field(min_length=1, max_length=64)
    session_id: str = Field(min_length=1, max_length=64)
    message_hash: str = Field(min_length=64, max_length=64)


@router.post("/agents/{agent_id}/card")
def publish_card(
    agent_id: str,
    payload: AgentCardRequest,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    agent = db.scalar(select(Agent).where(Agent.agent_id == agent_id))
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    card = db.scalar(select(AgentCard).where(AgentCard.agent_id == agent_id))
    if card is None:
        card = AgentCard(agent_id=agent_id)
        db.add(card)
    card.name = payload.name
    card.description = payload.description
    card.url = payload.url
    card.skills = payload.skills
    db.commit()
    db.refresh(card)
    return card


@router.get("/agents/{agent_id}/card")
def get_card(
    agent_id: str,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    card = db.scalar(select(AgentCard).where(AgentCard.agent_id == agent_id))
    if card is None:
        raise HTTPException(status_code=404, detail="Agent card not found")
    return card


@router.post("/communicate")
def communicate(
    payload: CommunicationRequest,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    source = db.scalar(select(Agent).where(Agent.agent_id == payload.source_agent_id))
    target = db.scalar(select(Agent).where(Agent.agent_id == payload.target_agent_id))
    if source is None or target is None:
        decision, reason = "DENY", "Source or target agent is not registered"
    elif payload.source_agent_id == payload.target_agent_id:
        decision, reason = "DENY", "Self-communication is not permitted"
    elif "agent_communication" not in source.permissions:
        decision, reason = "DENY", "Source agent lacks agent communication permission"
    else:
        decision, reason = "ALLOW", "Authorized agent-to-agent communication"

    record = AgentCommunication(
        source_agent_id=payload.source_agent_id,
        target_agent_id=payload.target_agent_id,
        session_id=payload.session_id,
        decision=decision,
        reason=reason,
    )
    db.add(record)
    db.commit()
    return {"decision": decision, "reason": reason}
