from sqlalchemy.orm import Session

from app.models.tool_call import ToolCall
from app.models.replay import ReplayRun, ReplayStep


def replay_session(db: Session, replay_id: str, source_session_id: str) -> ReplayRun:
    db.query(ReplayStep).filter(ReplayStep.replay_id == replay_id).delete()
    calls = list(
        db.query(ToolCall)
        .filter(ToolCall.session_id == source_session_id)
        .order_by(ToolCall.created_at.asc())
        .all()
    )
    divergences = 0
    for index, call in enumerate(calls):
        replay_decision = "DENY" if call.policy_decision == "DENY" else call.policy_decision
        diverged = replay_decision != call.policy_decision
        divergences += int(diverged)
        db.add(ReplayStep(
            replay_id=replay_id,
            step_index=index,
            tool_name=call.tool_name,
            recorded_decision=call.policy_decision,
            replay_decision=replay_decision,
            diverged=diverged,
            arguments_hash=call.arguments_hash,
            simulated_response={"mode": "simulated", "source": "recorded metadata", "note": "No real upstream execution"},
        ))
    run = db.query(ReplayRun).filter(ReplayRun.replay_id == replay_id).first()
    summary = {
        "step_count": len(calls),
        "divergence_count": divergences,
        "is_real_world_execution": False,
    }
    if run is None:
        run = ReplayRun(
            replay_id=replay_id,
            source_session_id=source_session_id,
            mode="simulated",
            status="completed",
            summary=summary,
        )
        db.add(run)
    else:
        run.mode = "simulated"
        run.status = "completed"
        run.summary = summary
    db.commit()
    db.refresh(run)
    return run
