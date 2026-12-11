from fastapi import APIRouter, Depends
from app.core.data_protection import reveal_prompt
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.database.session import get_db
from app.models import Scan, SecurityDecision
from app.services.scan_service import scan_orchestrator

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def get_dashboard_overview(db: Session = Depends(get_db)):
    total_scans = db.query(func.count(Scan.id)).scalar() or 0
    malicious_count = db.query(func.count(Scan.id)).filter(Scan.primary_attack_category != "BENIGN").scalar() or 0
    blocked_count = (
        db.query(func.count(SecurityDecision.id)).filter(SecurityDecision.decision == "BLOCK").scalar() or 0
    )
    review_count = (
        db.query(func.count(SecurityDecision.id)).filter(SecurityDecision.decision == "REVIEW").scalar() or 0
    )
    sanitized_count = (
        db.query(func.count(SecurityDecision.id)).filter(SecurityDecision.decision == "SANITIZE").scalar() or 0
    )
    avg_latency = db.query(func.avg(Scan.processing_time_ms)).scalar()

    risk_rows = db.query(Scan.risk_category, func.count(Scan.id)).group_by(Scan.risk_category).all()
    risk_distribution = {cat: count for cat, count in risk_rows}

    cat_rows = db.query(Scan.primary_attack_category, func.count(Scan.id)).group_by(Scan.primary_attack_category).all()
    attack_category_distribution = {cat: count for cat, count in cat_rows}

    recent_scans = (
        db.query(Scan)
        .options(joinedload(Scan.prompt_record), joinedload(Scan.decision))
        .order_by(Scan.created_at.desc())
        .limit(10)
        .all()
    )
    recent_events = [
        {
            "scan_id": s.id,
            "created_at": s.created_at.isoformat(),
            "source_type": s.prompt_record.source_type if s.prompt_record else "unknown",
            "risk_score": s.risk_score,
            "risk_category": s.risk_category,
            "attack_category": s.primary_attack_category,
            "decision": s.decision.decision if s.decision else "UNKNOWN",
            "prompt_preview": (reveal_prompt(s.prompt_record.raw_prompt)[:90] + "...") if s.prompt_record and len(reveal_prompt(s.prompt_record.raw_prompt)) > 90 else (reveal_prompt(s.prompt_record.raw_prompt) if s.prompt_record else ""),
        }
        for s in recent_scans
    ]

    detector_statuses = {
        "rule_based": {"status": "available", "detail": "YAML configurable rules engine"},
        "bert_classifier": scan_orchestrator.bert_detector.get_health(),
        "prompt_guard": scan_orchestrator.prompt_guard_detector.get_health(),
        "security_llm": scan_orchestrator.security_llm_detector.get_health(),
        "obfuscation": {"status": "available", "detail": "Unicode, Base64, Hex, Homoglyph inspector"},
    }

    return {
        "has_real_data": total_scans > 0,
        "metrics": {
            "total_prompts_scanned": total_scans,
            "malicious_prompts_detected": malicious_count,
            "blocked_attacks": blocked_count,
            "prompts_requiring_review": review_count,
            "sanitized_prompts": sanitized_count,
            "avg_detection_latency_ms": round(float(avg_latency), 2) if avg_latency is not None else 0.0,
        },
        "risk_distribution": risk_distribution,
        "attack_category_distribution": attack_category_distribution,
        "recent_security_events": recent_events,
        "detector_status": detector_statuses,
    }
