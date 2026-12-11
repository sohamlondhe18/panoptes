from fastapi import APIRouter, Depends, HTTPException, Query
from app.core.security import require_roles
from app.core.security import get_current_user_optional
from app.core.data_protection import reveal_prompt
from sqlalchemy.orm import Session, joinedload

from app.database.session import get_db
from app.models import Conversation, User

router = APIRouter(prefix="/conversations", tags=["conversations"])


def _scope_to_user(query, user: User | None):
    if user is None:
        return query.filter(Conversation.owner_id.is_(None))
    role = user.role.name if user.role else "viewer"
    if role not in ("admin", "analyst"):
        return query.filter(Conversation.owner_id == user.id)
    return query


@router.get("")
def list_conversations(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user_optional),
):
    rows = _scope_to_user(db.query(Conversation), current_user).order_by(Conversation.last_activity_at.desc()).limit(limit).all()
    return [
        {
            "id": c.id,
            "external_session_id": c.external_session_id,
            "title": c.title,
            "turn_count": c.turn_count,
            "accumulated_risk": c.accumulated_risk,
            "peak_risk": c.peak_risk,
            "conversation_decision": c.conversation_decision,
            "status": c.status,
            "last_activity_at": c.last_activity_at,
        }
        for c in rows
    ]


@router.get("/{conversation_id}")
def get_conversation_detail(
    conversation_id: str,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user_optional),
):
    conv = (
        _scope_to_user(db.query(Conversation), current_user)
        .options(joinedload(Conversation.messages))
        .filter(Conversation.id == conversation_id)
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    return {
        "id": conv.id,
        "external_session_id": conv.external_session_id,
        "title": conv.title,
        "turn_count": conv.turn_count,
        "accumulated_risk": conv.accumulated_risk,
        "peak_risk": conv.peak_risk,
        "conversation_decision": conv.conversation_decision,
        "status": conv.status,
        "retention_turns": conv.retention_turns,
        "last_activity_at": conv.last_activity_at,
        "messages": [
            {
                "id": m.id,
                "scan_id": m.scan_id,
                "turn_index": m.turn_index,
                "role": m.role,
                "source_type": m.source_type,
                "content": reveal_prompt(m.content),
                "turn_risk_score": m.turn_risk_score,
                "accumulated_risk_after": m.accumulated_risk_after,
                "decision": m.decision,
                "attack_indicators": m.attack_indicators,
                "multi_turn_flags": m.multi_turn_flags,
                "was_blocked": m.was_blocked,
                "created_at": m.created_at,
            }
            for m in conv.messages
        ],
    }


@router.delete("/{conversation_id}")
def delete_conversation(conversation_id: str, db: Session = Depends(get_db), _authorized=Depends(require_roles("admin", "analyst"))):
    conv = db.query(Conversation).filter(Conversation.id == conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    db.delete(conv)
    db.commit()
    return {"deleted": True, "id": conversation_id}
