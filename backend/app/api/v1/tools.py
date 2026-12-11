from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import get_current_user_optional, require_roles
from app.database.session import get_db
from app.models import ToolExecution, ToolPermission, User
from app.services.tool_security.tool_gateway import ToolSecurityGateway

router = APIRouter(prefix="/tools", tags=["tool-security"])
gateway = ToolSecurityGateway()


class ToolExecuteRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=80)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    source_type: str = Field(default="user_input")
    scan_id: Optional[str] = None
    from_sanitized_prompt: bool = False


class ToolApprovalRequest(BaseModel):
    approve: bool


@router.get("")
def list_tools_and_executions(db: Session = Depends(get_db)):
    perms = db.query(ToolPermission).order_by(ToolPermission.tool_name).all()
    execs = db.query(ToolExecution).order_by(ToolExecution.created_at.desc()).limit(50).all()
    return {
        "environment": "sandboxed_demonstration_tools",
        "permissions": [
            {
                "id": p.id,
                "tool_name": p.tool_name,
                "description": p.description,
                "permission_tier": p.permission_tier,
                "is_allowlisted": p.is_allowlisted,
                "requires_human_approval": p.requires_human_approval,
                "allow_untrusted_trigger": p.allow_untrusted_trigger,
                "allowed_args_schema": p.allowed_args_schema,
            }
            for p in perms
        ],
        "executions": [
            {
                "id": e.id,
                "scan_id": e.scan_id,
                "tool_name": e.tool_name,
                "requested_by_source": e.requested_by_source,
                "arguments_json": e.arguments_json,
                "status": e.status,
                "reason": e.reason,
                "approved_by": e.approved_by,
                "approved_at": e.approved_at,
                "output_json": e.output_json,
                "created_at": e.created_at,
            }
            for e in execs
        ],
    }


@router.post("/execute")
def execute_tool(
    payload: ToolExecuteRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    actor = current_user.username if current_user else "anonymous"
    rec = gateway.request_tool_execution(
        db=db,
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        source_type=payload.source_type,
        scan_id=payload.scan_id,
        from_sanitized_prompt=payload.from_sanitized_prompt,
        actor=actor,
    )
    return {
        "id": rec.id,
        "tool_name": rec.tool_name,
        "status": rec.status,
        "reason": rec.reason,
        "output_json": rec.output_json,
    }


@router.post("/executions/{execution_id}/approve")
def approve_tool_execution(
    execution_id: str,
    payload: ToolApprovalRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin")),
):
    approver = current_user.username if current_user else "soc_admin"
    rec = gateway.approve_tool_execution(db, execution_id, approver=approver, approve=payload.approve)
    if not rec:
        raise HTTPException(status_code=404, detail="Tool execution record not found")
    return {
        "id": rec.id,
        "tool_name": rec.tool_name,
        "status": rec.status,
        "reason": rec.reason,
        "approved_by": rec.approved_by,
        "output_json": rec.output_json,
    }
