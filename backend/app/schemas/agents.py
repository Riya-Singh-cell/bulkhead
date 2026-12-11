from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AgentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=2000)
    permissions: list[str] = Field(default_factory=list)


class AgentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    agent_id: str
    name: str
    description: str
    status: str
    permissions: list[str]
    last_seen_at: datetime | None
    created_at: datetime


class AgentCreated(AgentRead):
    agent_token: str
