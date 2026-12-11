from sqlalchemy.orm import Session

from app.models.session import AgentSession


def get_or_create_session(db: Session, session_id: str, agent_id: str) -> AgentSession:
    session = db.query(AgentSession).filter(AgentSession.session_id == session_id).first()
    if session is None:
        session = AgentSession(session_id=session_id, agent_id=agent_id, labels=["PUBLIC"])
        db.add(session)
        db.flush()
    return session


def add_labels(db: Session, session: AgentSession, labels: list[str]) -> AgentSession:
    merged = set(session.labels or [])
    merged.update(labels)
    session.labels = sorted(merged)
    if "SENSITIVE" in merged or "PRIVATE" in merged:
        session.security_level = "PRIVATE"
    elif "UNTRUSTED" in merged:
        session.security_level = "UNTRUSTED"
    else:
        session.security_level = "PUBLIC"
    db.flush()
    return session
