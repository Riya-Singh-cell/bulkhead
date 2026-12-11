import secrets
import hashlib
import hmac

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.agent import Agent
from app.schemas.agents import AgentCreate, AgentCreated, AgentRead

router = APIRouter(prefix="/agents", tags=["agents"])


@router.post("", response_model=AgentCreated, status_code=status.HTTP_201_CREATED)
def register_agent(
    payload: AgentCreate,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    if user.role != "administrator":
        raise HTTPException(status_code=403, detail="Administrator permission required")
    agent_id = f"agt_{secrets.token_hex(12)}"
    agent_token = f"bhagt_{secrets.token_urlsafe(32)}"
    agent = Agent(
        agent_id=agent_id,
        name=payload.name,
        description=payload.description,
        permissions=payload.permissions,
        status="registered",
        credential_hash=hashlib.sha256(agent_token.encode()).hexdigest(),
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)
    return AgentCreated(
        **AgentRead.model_validate(agent).model_dump(),
        agent_token=agent_token,
    )


@router.post("/{agent_id}/credential/rotate")
def rotate_agent_credential(
    agent_id: str,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    if user.role != "administrator":
        raise HTTPException(status_code=403, detail="Administrator permission required")
    agent = db.scalar(select(Agent).where(Agent.agent_id == agent_id))
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    agent_token = f"bhagt_{secrets.token_urlsafe(32)}"
    agent.credential_hash = hashlib.sha256(agent_token.encode()).hexdigest()
    db.commit()
    return {"agent_id": agent.agent_id, "agent_token": agent_token}


def verify_agent_credential(agent: Agent, credential: str | None) -> bool:
    if not credential or not agent.credential_hash:
        return False
    candidate_hash = hashlib.sha256(credential.encode()).hexdigest()
    return hmac.compare_digest(candidate_hash, agent.credential_hash)


@router.get("", response_model=list[AgentRead])
def list_agents(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    return list(db.scalars(select(Agent).order_by(Agent.created_at.desc())))


@router.get("/{agent_id}", response_model=AgentRead)
def get_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    agent = db.scalar(select(Agent).where(Agent.agent_id == agent_id))
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent
