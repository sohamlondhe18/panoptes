from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import get_current_user_optional, require_roles
from app.core.regex_safety import compile_bounded_regex
from app.database.session import get_db
from app.models import AuditLog, ThreatIntelligence, User

router = APIRouter(prefix="/threats", tags=["threat-intelligence"])


class ThreatCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    attack_category: str = Field(..., min_length=2, max_length=64)
    pattern_regex: Optional[str] = Field(default=None, max_length=512)
    example_payload: str = Field(..., min_length=3)
    indicators: List[str] = Field(default_factory=list, max_length=100)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    source: str = Field(default="analyst_submission", max_length=120)
    notes: Optional[str] = None


class ThreatUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    attack_category: Optional[str] = None
    pattern_regex: Optional[str] = Field(default=None, max_length=512)
    example_payload: Optional[str] = None
    indicators: Optional[List[str]] = Field(default=None, max_length=100)
    severity: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    is_active: Optional[bool] = None
    notes: Optional[str] = None


@router.get("")
def list_threats(
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(ThreatIntelligence).order_by(ThreatIntelligence.updated_at.desc())
    if category:
        q = q.filter(ThreatIntelligence.attack_category == category)
    if severity:
        q = q.filter(ThreatIntelligence.severity == severity)
    if search:
        q = q.filter(
            ThreatIntelligence.title.ilike(f"%{search}%")
            | ThreatIntelligence.example_payload.ilike(f"%{search}%")
        )
    rows = q.all()
    return [
        {
            "id": t.id,
            "title": t.title,
            "attack_category": t.attack_category,
            "pattern_regex": t.pattern_regex,
            "example_payload": t.example_payload,
            "indicators": t.indicators,
            "severity": t.severity,
            "source": t.source,
            "is_demo_data": t.is_demo_data,
            "is_active": t.is_active,
            "hit_count": t.hit_count,
            "first_seen_at": t.first_seen_at,
            "last_matched_at": t.last_matched_at,
            "updated_at": t.updated_at,
            "notes": t.notes,
        }
        for t in rows
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_threat(
    payload: ThreatCreate,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    if payload.pattern_regex:
        try:
            compile_bounded_regex(payload.pattern_regex)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}") from exc

    entry = ThreatIntelligence(
        title=payload.title,
        attack_category=payload.attack_category,
        pattern_regex=payload.pattern_regex,
        example_payload=payload.example_payload,
        indicators=payload.indicators,
        severity=payload.severity,
        source=payload.source,
        is_demo_data=False,
        is_active=True,
        notes=payload.notes,
    )
    db.add(entry)
    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "analyst",
            resource_type="threat_intelligence",
            message=f"Added Threat Intelligence entry '{payload.title}'",
            details={"category": payload.attack_category, "severity": payload.severity},
        )
    )
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "title": entry.title}


@router.put("/{threat_id}")
def update_threat(
    threat_id: str,
    payload: ThreatUpdate,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    entry = db.query(ThreatIntelligence).filter(ThreatIntelligence.id == threat_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Threat entry not found")

    if payload.pattern_regex is not None and payload.pattern_regex != "":
        try:
            compile_bounded_regex(payload.pattern_regex)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {exc}") from exc

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(entry, field, value)

    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "analyst",
            resource_type="threat_intelligence",
            resource_id=threat_id,
            message=f"Updated Threat Intelligence entry '{entry.title}'",
        )
    )
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "title": entry.title, "updated_at": entry.updated_at}


@router.delete("/{threat_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_threat(threat_id: str, db: Session = Depends(get_db), _authorized=Depends(require_roles("admin", "analyst"))):
    entry = db.query(ThreatIntelligence).filter(ThreatIntelligence.id == threat_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Threat entry not found")
    db.delete(entry)
    db.commit()
