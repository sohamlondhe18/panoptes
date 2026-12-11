from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.models import DetectorConfig
from app.schemas.auth import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    db_connected = False
    dialect = "unknown"
    try:
        db.execute(text("SELECT 1"))
        db_connected = True
        dialect = db.bind.dialect.name if db.bind else "unknown"
    except Exception:
        db_connected = False

    detectors = db.query(DetectorConfig).all() if db_connected else []
    detectors_summary = {d.detector_name: d.status for d in detectors}

    return HealthResponse(
        status="healthy" if db_connected else "degraded",
        app_name=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        database_connected=db_connected,
        database_dialect=dialect,
        redis_enabled=settings.REDIS_ENABLED,
        timestamp=datetime.now(timezone.utc),
        detectors_summary=detectors_summary,
    )
