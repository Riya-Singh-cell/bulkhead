from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.evaluation import EvaluationRun
from app.services.evaluation_service import run_evaluation

router = APIRouter(prefix="/evaluations", tags=["security-evaluation"])


@router.get("")
def list_evaluations(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    return db.query(EvaluationRun).order_by(EvaluationRun.created_at.desc()).all()


@router.post("/run")
def execute_evaluation(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    return run_evaluation(db)
