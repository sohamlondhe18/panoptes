from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, joinedload

from app.core.security import get_current_user_optional, require_roles
from app.core.config import settings
from app.core.data_protection import reveal_prompt
from app.database.session import get_db
from app.models import AuditLog, PromptRecord, Scan, SecurityDecision, ThreatIntelligence, User
from app.schemas.scan import (
    DecisionOut,
    DetectorResultOut,
    HighlightedSpan,
    NormalizationOut,
    OutputSecurityOut,
    ProvenanceOut,
    ScanRequest,
    ScanResponse,
    ScanSummaryOut,
    TargetLlmOut,
)
from app.services.detection.normalizer import PromptNormalizer
from app.services.scan_service import scan_orchestrator

router = APIRouter(tags=["scan"])


class HumanReviewRequest(BaseModel):
    decision: str = Field(..., pattern="^(ALLOW|BLOCK)$")
    notes: Optional[str] = Field(default=None, max_length=500)


@router.post("/scan", response_model=ScanResponse)
def scan_prompt(
    payload: ScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
) -> ScanResponse:
    actor = current_user.username if current_user else "anonymous"
    user_id = current_user.id if current_user else None
    ip = request.client.host if request.client else None
    return scan_orchestrator.run_scan(db=db, request=payload, actor=actor, user_id=user_id, ip_address=ip, persist=True)


@router.post("/scan/conversation", response_model=ScanResponse)
def scan_conversation_turn(
    payload: ScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
) -> ScanResponse:
    conv_req = payload.model_copy(update={"conversation_mode": True})
    actor = current_user.username if current_user else "anonymous"
    user_id = current_user.id if current_user else None
    ip = request.client.host if request.client else None
    return scan_orchestrator.run_scan(db=db, request=conv_req, actor=actor, user_id=user_id, ip_address=ip, persist=True)


@router.get("/scans", response_model=List[ScanSummaryOut])
def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    category: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
) -> List[ScanSummaryOut]:
    query = (
        db.query(Scan)
        .options(joinedload(Scan.prompt_record), joinedload(Scan.decision))
        .order_by(Scan.created_at.desc())
    )
    if current_user and (current_user.role.name if current_user.role else "viewer") not in ("admin", "analyst"):
        query = query.filter(Scan.user_id == current_user.id)
    if category:
        query = query.filter(Scan.primary_attack_category == category)
    if decision:
        query = query.join(SecurityDecision).filter(SecurityDecision.decision == decision)
    if search:
        if settings.STORE_RAW_PROMPT_ENCRYPTED:
            raise HTTPException(status_code=400, detail="Search is unavailable while raw prompt encryption is enabled.")
        query = query.join(PromptRecord).filter(PromptRecord.raw_prompt.ilike(f"%{search}%"))

    rows = query.offset(offset).limit(limit).all()
    results: List[ScanSummaryOut] = []
    for s in rows:
        raw = reveal_prompt(s.prompt_record.raw_prompt) if s.prompt_record else ""
        results.append(
            ScanSummaryOut(
                scan_id=s.id,
                created_at=s.created_at,
                source_type=s.prompt_record.source_type if s.prompt_record else "unknown",
                trust_level=s.prompt_record.trust_level if s.prompt_record else "unknown",
                risk_score=s.risk_score,
                risk_category=s.risk_category,
                primary_attack_category=s.primary_attack_category,
                decision=s.decision.decision if s.decision else "UNKNOWN",
                prompt_preview=raw[:140] + ("..." if len(raw) > 140 else ""),
                processing_time_ms=s.processing_time_ms,
            )
        )
    return results


@router.get("/scan/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
) -> ScanResponse:
    query = (
        db.query(Scan)
        .options(
            joinedload(Scan.prompt_record),
            joinedload(Scan.detection_results),
            joinedload(Scan.decision),
        )
        .filter(Scan.id == scan_id)
    )
    if current_user and (current_user.role.name if current_user.role else "viewer") not in ("admin", "analyst"):
        query = query.filter(Scan.user_id == current_user.id)
    scan = query.first()
    if not scan or not scan.prompt_record or not scan.decision:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    raw_prompt = reveal_prompt(scan.prompt_record.raw_prompt)
    norm = PromptNormalizer().normalize(raw_prompt)
    matched_threats = []
    if scan.matched_threat_ids:
        threats = db.query(ThreatIntelligence).filter(ThreatIntelligence.id.in_(scan.matched_threat_ids)).all()
        matched_threats = [
            {"id": t.id, "title": t.title, "category": t.attack_category, "severity": t.severity, "is_demo_data": t.is_demo_data}
            for t in threats
        ]

    return ScanResponse(
        scan_id=scan.id,
        created_at=scan.created_at,
        raw_prompt=raw_prompt,
        normalization=NormalizationOut(
            original_length=norm.original_length,
            normalized_length=norm.normalized_length,
            normalized_prompt=scan.prompt_record.normalized_prompt,
            transformations_applied=norm.transformations_applied,
            invisible_chars_removed=norm.invisible_chars_removed,
            unicode_normalized=norm.unicode_normalized,
        ),
        detectors=[
            DetectorResultOut(
                detector_name=d.detector_name,
                status=d.status,
                is_malicious=d.is_malicious,
                attack_category=d.attack_category,
                confidence=d.confidence,
                risk_contribution=d.risk_contribution,
                severity=d.severity,
                evidence=d.evidence,
                explanation=d.explanation,
                raw_output=d.raw_output,
                error_message=d.error_message,
                latency_ms=d.latency_ms,
            )
            for d in scan.detection_results
        ],
        provenance=ProvenanceOut(
            source_type=scan.prompt_record.source_type,
            trust_level=scan.prompt_record.trust_level,
            source_identifier=scan.prompt_record.source_identifier,
            provenance_risk=scan.prompt_record.provenance_risk,
            evidence=scan.prompt_record.provenance_metadata.get("evidence", []),
        ),
        multi_turn=None,
        risk_score=scan.risk_score,
        risk_category=scan.risk_category,
        primary_attack_category=scan.primary_attack_category,
        detected_categories=scan.detected_categories,
        detector_disagreement=scan.detector_disagreement,
        fusion_explanation=scan.fusion_explanation,
        decision=DecisionOut(
            decision=scan.decision.decision,
            rationale=scan.decision.rationale,
            requires_human_review=scan.decision.requires_human_review,
            sanitization_applied=scan.decision.sanitization_applied,
            sanitized_prompt=scan.prompt_record.sanitized_prompt,
            policy_triggers=scan.decision.policy_triggers,
        ),
        highlighted_spans=[HighlightedSpan(**sp) for sp in scan.highlighted_spans],
        matched_threats=matched_threats,
        target_llm=TargetLlmOut(**scan.target_llm_result) if scan.target_llm_result else None,
        output_security=OutputSecurityOut(**scan.output_security_result) if scan.output_security_result else None,
        processing_time_ms=scan.processing_time_ms,
    )


@router.post("/scan/{scan_id}/review")
def submit_human_review(
    scan_id: str,
    payload: HumanReviewRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    decision_row = db.query(SecurityDecision).filter(SecurityDecision.scan_id == scan_id).first()
    if not decision_row:
        raise HTTPException(status_code=404, detail="Scan decision not found")

    reviewer = current_user.username if current_user else "soc_reviewer"
    decision_row.decision = payload.decision
    decision_row.requires_human_review = False
    decision_row.reviewed_by = reviewer
    decision_row.reviewed_at = datetime.now(timezone.utc)
    if payload.notes:
        decision_row.rationale = f"{decision_row.rationale} | Human review ({reviewer}): {payload.notes}"

    db.add(
        AuditLog(
            event_type="decision_event",
            severity="info",
            actor=reviewer,
            resource_type="scan",
            resource_id=scan_id,
            scan_id=scan_id,
            message=f"Human review override applied: {payload.decision}",
            details={"decision": payload.decision, "notes": payload.notes},
        )
    )
    db.commit()
    return {"scan_id": scan_id, "decision": decision_row.decision, "reviewed_by": reviewer}
