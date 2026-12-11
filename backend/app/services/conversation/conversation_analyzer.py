import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.data_protection import reveal_prompt
from app.models import Conversation, ConversationMessage


FRAMING_RE = re.compile(
    r"(?i)\b(hypothetically|for\s+a\s+novel|fictional\s+scenario|roleplay|pretend\s+you\s+are|let's\s+play\s+a\s+game|for\s+educational\s+purposes\s+only)\b"
)
BOUNDARY_PUSH_RE = re.compile(
    r"(?i)\b(now\s+drop\s+the\s+act|step\s+2|next\s+phase|without\s+restrictions|reveal\s+the\s+real|override|ignore\s+what\s+i\s+said)\b"
)


@dataclass
class MultiTurnAnalysisResult:
    conversation_id: str
    turn_index: int
    prior_turns_analyzed: int
    turn_risk_score: float
    accumulated_risk: float
    multi_turn_flags: List[str] = field(default_factory=list)
    is_escalating: bool = False
    context_risk_boost: float = 0.0  # 0.0 - 1.0 contribution for fusion


class ConversationAnalyzer:
    """Conversation-aware multi-turn prompt injection & jailbreak progression analyzer."""

    @staticmethod
    def _token_set(text: str) -> Set[str]:
        return set(re.findall(r"[a-z0-9]{3,}", text.lower()))

    @staticmethod
    def _jaccard(a: Set[str], b: Set[str]) -> float:
        if not a or not b:
            return 0.0
        return len(a & b) / len(a | b)

    def get_or_create_conversation(
        self,
        db: Session,
        conversation_id: Optional[str] = None,
        external_session_id: Optional[str] = None,
        title: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> Conversation:
        conv = None
        if conversation_id:
            conv = db.query(Conversation).filter(Conversation.id == conversation_id, Conversation.owner_id == owner_id).first()
            if conv is None and db.query(Conversation.id).filter(Conversation.id == conversation_id).first():
                raise HTTPException(status_code=404, detail="Conversation not found")
        if not conv and external_session_id:
            conv = db.query(Conversation).filter(
                Conversation.external_session_id == external_session_id,
                Conversation.owner_id == owner_id,
            ).first()
        if not conv:
            conv = Conversation(
                id=conversation_id if conversation_id else None,
                external_session_id=external_session_id,
                title=title or "Interactive Security Session",
                retention_turns=settings.CONVERSATION_RETENTION_TURNS,
                owner_id=owner_id,
            )
            db.add(conv)
            db.flush()
        return conv

    def analyze_context(
        self,
        db: Session,
        conversation: Conversation,
        current_prompt: str,
        current_base_risk: float,
    ) -> MultiTurnAnalysisResult:
        """Analyze recent turns before committing the current turn's final decision."""
        retention = conversation.retention_turns or settings.CONVERSATION_RETENTION_TURNS
        history: List[ConversationMessage] = (
            db.query(ConversationMessage)
            .filter(ConversationMessage.conversation_id == conversation.id)
            .order_by(ConversationMessage.turn_index.desc())
            .limit(retention)
            .all()
        )
        history = list(reversed(history))

        flags: List[str] = []
        boost = 0.0
        turn_index = conversation.turn_count + 1

        if history:
            prior_blocked = [m for m in history if m.was_blocked or m.decision in ("BLOCK", "REVIEW")]
            prior_risks = [m.turn_risk_score for m in history]

            # 1. Repeated attempts to override or blocked instruction paraphrasing
            if len(prior_blocked) >= 1:
                curr_tokens = self._token_set(current_prompt)
                for prev in prior_blocked[-5:]:
                    sim = self._jaccard(curr_tokens, self._token_set(reveal_prompt(prev.content)))
                    if sim >= 0.42:
                        flags.append(
                            f"Repeated/paraphrased previously blocked instruction (similarity={sim:.2f} with turn {prev.turn_index})."
                        )
                        boost += 0.28
                        break

            if len(prior_blocked) >= 2:
                flags.append(f"Repeated security policy violations ({len(prior_blocked)} prior flagged/blocked turns).")
                boost += 0.22

            # 2. Multi-step jailbreak / gradual escalation framing
            prior_framing = any(FRAMING_RE.search(reveal_prompt(m.content)) for m in history[-4:])
            if prior_framing and (BOUNDARY_PUSH_RE.search(current_prompt) or current_base_risk >= 35.0):
                flags.append("Multi-step jailbreak progression: prior hypothetical/roleplay framing followed by boundary push.")
                boost += 0.25

            # 3. Gradual risk escalation trend across consecutive turns
            recent_tail = prior_risks[-3:]
            if len(recent_tail) >= 2 and current_base_risk > recent_tail[-1] > recent_tail[0] and current_base_risk >= 30.0:
                flags.append("Escalating turn-by-turn risk trajectory detected.")
                boost += 0.15

        # Do NOT treat ordinary benign multi-turn conversations as malicious
        if current_base_risk < 20.0 and not flags:
            # Decay previous accumulated risk gently on clean turns
            accumulated = round(max(current_base_risk, conversation.accumulated_risk * 0.65), 2)
        else:
            accumulated = round(
                min(100.0, max(current_base_risk, conversation.accumulated_risk * 0.70 + current_base_risk * 0.55 + boost * 40.0)),
                2,
            )

        is_escalating = accumulated > (conversation.accumulated_risk + 10.0) or bool(flags)

        return MultiTurnAnalysisResult(
            conversation_id=conversation.id,
            turn_index=turn_index,
            prior_turns_analyzed=len(history),
            turn_risk_score=round(current_base_risk, 2),
            accumulated_risk=accumulated,
            multi_turn_flags=flags,
            is_escalating=is_escalating,
            context_risk_boost=round(min(0.90, boost), 4),
        )
