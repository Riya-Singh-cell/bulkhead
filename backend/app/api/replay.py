from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.replay import ReplayRun, ReplayStep
from app.services.replay_service import replay_session

router = APIRouter(prefix="/replay", tags=["replay"])


@router.get("/runs")
def list_runs(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    return db.query(ReplayRun).order_by(ReplayRun.created_at.desc()).all()


@router.post("/sessions/{session_id}")
def replay_recorded_session(
    session_id: str,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    existing = db.query(ReplayRun).filter(ReplayRun.source_session_id == session_id).first()
    replay_id = existing.replay_id if existing is not None else str(uuid4())
    run = replay_session(db, replay_id, session_id)
    steps = db.query(ReplayStep).filter(ReplayStep.replay_id == replay_id).order_by(ReplayStep.step_index.asc()).all()
    return {"run": run, "steps": steps}


@router.get("/runs/{replay_id}")
def get_run(
    replay_id: str,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    run = db.query(ReplayRun).filter(ReplayRun.replay_id == replay_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Replay run not found")
    steps = db.query(ReplayStep).filter(ReplayStep.replay_id == replay_id).order_by(ReplayStep.step_index.asc()).all()
    return {"run": run, "steps": steps}
