from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import mask_api_key
from app.core.security import get_current_user_optional, require_roles
from app.database.session import get_db
from app.models import AuditLog, PromptRecord, SystemSetting, User
from app.services.scan_service import scan_orchestrator

router = APIRouter(tags=["settings"])


class RiskThresholdsUpdate(BaseModel):
    low_max: int = Field(..., ge=0, le=90)
    medium_max: int = Field(..., ge=1, le=95)
    high_max: int = Field(..., ge=2, le=99)


class SecurityPolicyUpdate(BaseModel):
    block_on_critical: bool = True
    sanitize_untrusted_indirect: bool = True
    require_review_on_disagreement: bool = True
    disagreement_threshold: float = Field(default=0.45, ge=0.1, le=1.0)
    prompt_retention_days: int = Field(default=30, ge=1, le=365)
    conversation_retention_turns: int = Field(default=20, ge=1, le=200)


class RulesYamlUpdate(BaseModel):
    version: str = "1.0.0"
    description: Optional[str] = None
    benign_context_indicators: list = Field(default_factory=list)
    rules: list = Field(default_factory=list)


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)):
    rows = db.query(SystemSetting).all()
    persisted = {r.key: r.value_json for r in rows}

    db_status = {"connected": False, "dialect": "unknown"}
    try:
        db.execute(text("SELECT 1"))
        db_status = {"connected": True, "dialect": db.bind.dialect.name if db.bind else "unknown"}
    except Exception as exc:
        db_status = {"connected": False, "dialect": "error", "error": str(exc)}

    return {
        "api": {
            "app_name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.APP_ENV,
            "api_v1_prefix": settings.API_V1_PREFIX,
            "rate_limit_rpm": settings.RATE_LIMIT_REQUESTS_PER_MINUTE,
            "auth_required_for_reads": settings.AUTH_REQUIRED_FOR_READS,
        },
        "models": {
            "bert_model_name": settings.BERT_MODEL_NAME,
            "bert_enabled": settings.BERT_ENABLED,
            "prompt_guard_model_id": settings.PROMPT_GUARD_MODEL_ID,
            "prompt_guard_enabled": settings.PROMPT_GUARD_ENABLED,
            "security_llm_provider": settings.SECURITY_LLM_PROVIDER,
            "security_llm_model": settings.SECURITY_LLM_MODEL,
            "security_llm_api_key_masked": mask_api_key(settings.SECURITY_LLM_API_KEY),
            "target_llm_provider": settings.TARGET_LLM_PROVIDER,
            "target_llm_model": settings.TARGET_LLM_MODEL,
            "target_llm_api_key_masked": mask_api_key(settings.TARGET_LLM_API_KEY),
        },
        "database": db_status,
        "risk_thresholds": persisted.get(
            "risk_thresholds",
            {"low_max": settings.RISK_LOW_MAX, "medium_max": settings.RISK_MEDIUM_MAX, "high_max": settings.RISK_HIGH_MAX},
        ),
        "security_policy": persisted.get(
            "security_policy",
            {
                "block_on_critical": True,
                "sanitize_untrusted_indirect": True,
                "require_review_on_disagreement": True,
                "disagreement_threshold": 0.45,
                "prompt_retention_days": settings.PROMPT_RETENTION_DAYS,
                "conversation_retention_turns": settings.CONVERSATION_RETENTION_TURNS,
            },
        ),
    }


@router.put("/settings/risk-thresholds")
def update_risk_thresholds(
    payload: RiskThresholdsUpdate,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin")),
):
    if not (payload.low_max < payload.medium_max < payload.high_max):
        raise HTTPException(status_code=400, detail="Thresholds must satisfy low_max < medium_max < high_max")

    row = db.query(SystemSetting).filter(SystemSetting.key == "risk_thresholds").first()
    val = {
        "low_max": payload.low_max,
        "medium_max": payload.medium_max,
        "high_max": payload.high_max,
        "note": "Configurable thresholds; not validated scientific thresholds.",
    }
    if row:
        row.value_json = val
    else:
        db.add(SystemSetting(key="risk_thresholds", value_json=val))

    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "admin",
            message="Updated risk fusion thresholds",
            details=val,
        )
    )
    db.commit()
    return val


@router.put("/settings/security-policy")
def update_security_policy(
    payload: SecurityPolicyUpdate,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin")),
):
    row = db.query(SystemSetting).filter(SystemSetting.key == "security_policy").first()
    val = payload.model_dump()
    if row:
        row.value_json = val
    else:
        db.add(SystemSetting(key="security_policy", value_json=val))

    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "admin",
            message="Updated security & retention policy",
            details=val,
        )
    )
    db.commit()
    return val


@router.get("/rules")
def get_rules():
    return scan_orchestrator.rule_detector.get_rules_raw()


@router.put("/rules")
def update_rules(
    payload: RulesYamlUpdate,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin")),
):
    try:
        scan_orchestrator.rule_detector.update_rules_raw(payload.model_dump())
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid rule regex or structure: {exc}") from exc

    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "admin",
            message=f"Updated detection rules YAML ({len(payload.rules)} rules)",
        )
    )
    db.commit()
    return {"updated": True, "rule_count": len(payload.rules)}


@router.post("/maintenance/purge-expired")
def purge_expired_prompts(db: Session = Depends(get_db), _authorized=Depends(require_roles("admin"))):
    now = datetime.now(timezone.utc)
    deleted = db.query(PromptRecord).filter(PromptRecord.expires_at.isnot(None), PromptRecord.expires_at < now).delete()
    db.commit()
    return {"purged_prompt_records": deleted}
