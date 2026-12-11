from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import mask_api_key
from app.core.security import require_roles
from app.database.session import get_db
from app.models import DetectorConfig, ModelVersion
from app.services.scan_service import scan_orchestrator

router = APIRouter(prefix="/models", tags=["models"])


@router.get("")
def get_models_status(db: Session = Depends(get_db)):
    bert_health = scan_orchestrator.bert_detector.get_health()
    pg_health = scan_orchestrator.prompt_guard_detector.get_health()
    sec_llm_health = scan_orchestrator.security_llm_detector.get_health()

    now = datetime.now(timezone.utc)
    # Sync live availability into DetectorConfig without faking success
    status_updates = {
        "rule_based": ("available", None),
        "bert_classifier": (bert_health["status"], bert_health.get("error")),
        "prompt_guard": (pg_health["status"], pg_health.get("error")),
        "security_llm": (sec_llm_health["status"], sec_llm_health.get("error")),
        "obfuscation": ("available", None),
    }
    configs = db.query(DetectorConfig).all()
    for cfg in configs:
        if cfg.detector_name in status_updates:
            st, err = status_updates[cfg.detector_name]
            cfg.status = st
            cfg.last_error = err
            cfg.last_health_check = now
    db.commit()

    versions = db.query(ModelVersion).order_by(ModelVersion.created_at.desc()).all()

    return {
        "detectors": {
            "rule_based": {
                "display_name": "Layer 1: Rule-Based Detection",
                "status": "available",
                "config_path": settings.RULES_CONFIG_PATH,
                "last_health_check": now,
            },
            "bert_classifier": {**bert_health, "last_health_check": now},
            "prompt_guard": {
                **pg_health,
                "hf_token": mask_api_key(settings.HF_TOKEN),
                "last_health_check": now,
            },
            "security_llm": {
                **sec_llm_health,
                "base_url": settings.SECURITY_LLM_BASE_URL,
                "api_key": mask_api_key(settings.SECURITY_LLM_API_KEY),
                "timeout_seconds": settings.SECURITY_LLM_TIMEOUT_SECONDS,
                "last_health_check": now,
            },
            "obfuscation": {
                "display_name": "Layer 5: Pattern & Obfuscation Analysis",
                "status": "available",
                "last_health_check": now,
            },
        },
        "target_llm": {
            "provider": settings.TARGET_LLM_PROVIDER,
            "model": settings.TARGET_LLM_MODEL,
            "base_url": settings.TARGET_LLM_BASE_URL,
            "api_key": mask_api_key(settings.TARGET_LLM_API_KEY),
            "is_mock": settings.TARGET_LLM_PROVIDER.lower() == "mock",
            "timeout_seconds": settings.TARGET_LLM_TIMEOUT_SECONDS,
        },
        "model_versions": [
            {
                "id": v.id,
                "model_family": v.model_family,
                "version_tag": v.version_tag,
                "checkpoint_path": v.checkpoint_path,
                "is_trained": v.is_trained,
                "is_active": v.is_active,
                "training_config": v.training_config,
                "metrics_json": v.metrics_json,
                "dataset_name": v.dataset_name,
                "notes": v.notes,
                "created_at": v.created_at,
            }
            for v in versions
        ],
    }


@router.post("/bert/reload")
def reload_bert(_authorized=Depends(require_roles("admin"))):
    scan_orchestrator.bert_detector.reload()
    return scan_orchestrator.bert_detector.get_health()


@router.post("/prompt-guard/probe")
def probe_prompt_guard(_authorized=Depends(require_roles("admin"))):
    return scan_orchestrator.prompt_guard_detector.probe_load()
