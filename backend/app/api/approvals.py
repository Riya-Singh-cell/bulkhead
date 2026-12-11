from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.approval import Approval
from app.models.user import User

router = APIRouter(prefix="/approvals", tags=["approvals"])


class ApprovalDecision(BaseModel):
    decision: str


@router.get("")
def list_approvals(
    status: str | None = None,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    query = db.query(Approval)
    if status:
        query = query.filter(Approval.status == status)
    return query.order_by(Approval.created_at.desc()).all()


@router.post("/{approval_id}/decision")
def decide(
    approval_id: str,
    payload: ApprovalDecision,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if user.role not in {"administrator", "approver"}:
        raise HTTPException(status_code=403, detail="Approval permission required")
    if payload.decision not in {"approve", "reject"}:
        raise HTTPException(status_code=422, detail="Decision must be approve or reject")

    approval = db.query(Approval).filter(Approval.approval_id == approval_id).first()
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    if approval.status != "pending":
        raise HTTPException(status_code=409, detail="Approval decision has already been recorded")
    expires_at = approval.expires_at
    if expires_at.tzinfo is not None:
        expires_at = expires_at.astimezone(UTC).replace(tzinfo=None)
    if expires_at <= datetime.now(UTC).replace(tzinfo=None, microsecond=0):
        approval.status = "expired"
        approval.decided_by = user.email
        approval.decided_at = datetime.now(UTC)
        db.commit()
        raise HTTPException(status_code=410, detail="Approval expired; request denied")

    approval.status = "approved" if payload.decision == "approve" else "rejected"
    approval.decided_by = user.email
    approval.decided_at = datetime.now(UTC)
    db.commit()
    db.refresh(approval)
    return approval
