from datetime import datetime

from pydantic import BaseModel


class DashboardMetrics(BaseModel):
    registered_agents: int
    active_sessions: int
    tool_calls: int
    blocked_requests: int
    pending_approvals: int
    security_events: int


class ActivityItem(BaseModel):
    id: int
    type: str
    title: str
    timestamp: datetime
