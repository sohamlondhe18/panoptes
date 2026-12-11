from datetime import datetime, timezone
from typing import Dict, List

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.core.regex_safety import RegexExecutionTimeout, bounded_search, compile_bounded_regex
from app.models import ThreatIntelligence

logger = get_logger(__name__)


class ThreatIntelligenceService:
    """Matches prompts against stored Threat Intelligence entries and manages CRUD."""

    def match_prompt(self, db: Session, text: str) -> List[Dict]:
        entries = db.query(ThreatIntelligence).filter(ThreatIntelligence.is_active.is_(True)).all()
        matched: List[Dict] = []
        lower_text = text.lower()
        now = datetime.now(timezone.utc)

        for entry in entries:
            hit = False
            if entry.pattern_regex:
                try:
                    compiled = compile_bounded_regex(entry.pattern_regex)
                    if bounded_search(compiled, text):
                        hit = True
                except RegexExecutionTimeout:
                    logger.warning("threat_regex_timeout", threat_id=entry.id)
                except ValueError:
                    logger.warning("threat_regex_invalid_or_oversized", threat_id=entry.id)
            if not hit and entry.indicators:
                for ind in entry.indicators:
                    if isinstance(ind, str) and len(ind) >= 5 and ind.lower() in lower_text:
                        hit = True
                        break
            if hit:
                entry.hit_count += 1
                entry.last_matched_at = now
                matched.append(
                    {
                        "id": entry.id,
                        "title": entry.title,
                        "category": entry.attack_category,
                        "severity": entry.severity,
                        "source": entry.source,
                        "is_demo_data": entry.is_demo_data,
                    }
                )

        if matched:
            db.flush()
        return matched
