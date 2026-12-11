from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.agent import Agent
from app.models.tool_call import ToolCall
from app.models.approval import Approval
from app.models.session import AgentSession
from app.schemas.dashboard import ActivityItem, DashboardMetrics

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/metrics", response_model=DashboardMetrics)
def metrics(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    agent_count = db.scalar(select(func.count()).select_from(Agent)) or 0
    tool_call_count = db.scalar(select(func.count()).select_from(ToolCall)) or 0
    blocked_count = db.scalar(
        select(func.count()).select_from(ToolCall).where(ToolCall.policy_decision == "DENY")
    ) or 0
    active_sessions = db.scalar(select(func.count()).select_from(AgentSession)) or 0
    pending_approvals = db.scalar(
        select(func.count()).select_from(Approval).where(Approval.status == "pending")
    ) or 0
    security_events = blocked_count + pending_approvals
    return DashboardMetrics(
        registered_agents=agent_count,
        active_sessions=active_sessions,
        tool_calls=tool_call_count,
        blocked_requests=blocked_count,
        pending_approvals=pending_approvals,
        security_events=security_events,
    )


@router.get("/activity", response_model=list[ActivityItem])
def activity(_user=Depends(get_current_user)):
    return []
