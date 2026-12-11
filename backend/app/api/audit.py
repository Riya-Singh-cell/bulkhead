from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core.database import get_db
from app.models.audit import AuditRecord
from app.services.audit_service import verify_audit_chain

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("/records")
def list_records(
    limit: int = 100,
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    limit = max(1, min(limit, 1000))
    return db.query(AuditRecord).order_by(AuditRecord.sequence.desc()).limit(limit).all()


@router.get("/verify")
def verify(
    db: Session = Depends(get_db),
    _user=Depends(get_current_user),
):
    return verify_audit_chain(db)
