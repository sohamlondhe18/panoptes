from fastapi import APIRouter, Depends

from app.api.v1 import (
    audit,
    auth,
    conversations,
    dashboard,
    datasets,
    evaluation,
    health,
    models,
    scan,
    settings,
    threats,
    tools,
)
from app.core.security import api_authentication_guard

api_router = APIRouter(dependencies=[Depends(api_authentication_guard)])
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(scan.router)
api_router.include_router(dashboard.router)
api_router.include_router(threats.router)
api_router.include_router(conversations.router)
api_router.include_router(models.router)
api_router.include_router(evaluation.router)
api_router.include_router(datasets.router)
api_router.include_router(audit.router)
api_router.include_router(settings.router)
api_router.include_router(tools.router)
