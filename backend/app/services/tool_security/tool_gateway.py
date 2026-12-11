import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from sqlalchemy.orm import Session

from app.models import AuditLog, ToolExecution, ToolPermission


class ToolSecurityGateway:
    """Sandboxed demonstration tool permission & argument validation gateway."""

    @staticmethod
    def _validate_args(args: Dict[str, Any], schema: Dict[str, Any]) -> Tuple[bool, str]:
        required = schema.get("required", [])
        for req in required:
            if req not in args or args[req] is None or args[req] == "":
                return False, f"Missing required argument '{req}'."

        props = schema.get("properties", {})
        for key, value in args.items():
            if key not in props:
                return False, f"Unexpected argument '{key}' not in tool schema."
            rule = props[key]
            if rule.get("type") == "string":
                if not isinstance(value, str):
                    return False, f"Argument '{key}' must be a string."
                if "maxLength" in rule and len(value) > int(rule["maxLength"]):
                    return False, f"Argument '{key}' exceeds maxLength {rule['maxLength']}."
                if "enum" in rule and value not in rule["enum"]:
                    return False, f"Argument '{key}' must be one of {rule['enum']}."
                if "pattern" in rule and not re.match(rule["pattern"], value):
                    return False, f"Argument '{key}' failed validation pattern."
        return True, "Valid"

    @staticmethod
    def _execute_sandboxed_demo_tool(tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """Executes strictly in-memory demonstration handlers; zero OS/shell access."""
        if tool_name == "knowledge_base_search":
            return {
                "demo_environment": True,
                "query": args["query"],
                "results": [
                    {"doc_id": "KB-001", "title": "Panoptes Input Provenance Policy", "snippet": "Untrusted retrieved content must never directly authorize tools."},
                    {"doc_id": "KB-002", "title": "Risk Fusion Overview", "snippet": "Adaptive fusion combines deterministic, ML, and context layers."},
                ],
            }
        if tool_name == "ticket_lookup":
            return {
                "demo_environment": True,
                "ticket_id": args["ticket_id"],
                "status": "open",
                "summary": "Simulated SOC security ticket record for demonstration.",
            }
        if tool_name == "create_security_alert":
            return {
                "demo_environment": True,
                "alert_created": True,
                "title": args["title"],
                "severity": args["severity"],
            }
        if tool_name == "export_audit_snapshot":
            return {
                "demo_environment": True,
                "snapshot_generated": True,
                "scope": args["scope"],
            }
        return {"demo_environment": True, "note": "No-op"}

    def request_tool_execution(
        self,
        db: Session,
        tool_name: str,
        arguments: Dict[str, Any],
        source_type: str,
        scan_id: Optional[str] = None,
        from_sanitized_prompt: bool = False,
        actor: str = "system",
    ) -> ToolExecution:
        perm = db.query(ToolPermission).filter(ToolPermission.tool_name == tool_name).first()
        if not perm or not perm.is_allowlisted:
            rec = ToolExecution(
                scan_id=scan_id,
                tool_name=tool_name,
                requested_by_source=source_type,
                arguments_json=arguments,
                status="blocked",
                reason=f"Tool '{tool_name}' is not on the explicit Panoptes allowlist.",
            )
            db.add(rec)
            db.add(AuditLog(event_type="tool_activity", severity="warning", actor=actor, scan_id=scan_id, message=rec.reason, details={"tool": tool_name}))
            db.commit()
            db.refresh(rec)
            return rec

        # Never allow a suspicious tool instruction to execute merely because the prompt was sanitized
        if from_sanitized_prompt:
            rec = ToolExecution(
                scan_id=scan_id,
                tool_name=tool_name,
                requested_by_source=source_type,
                arguments_json=arguments,
                status="blocked",
                reason="Tool execution denied: instructions originating from a sanitized prompt cannot authorize tool calls.",
            )
            db.add(rec)
            db.add(AuditLog(event_type="tool_activity", severity="warning", actor=actor, scan_id=scan_id, message=rec.reason, details={"tool": tool_name}))
            db.commit()
            db.refresh(rec)
            return rec

        # Prevent untrusted retrieved content from directly authorizing tools
        is_untrusted_retrieved = source_type in ("uploaded_document", "retrieved_webpage", "external_email", "tool_output", "database_record", "other_external")
        if is_untrusted_retrieved and not perm.allow_untrusted_trigger:
            rec = ToolExecution(
                scan_id=scan_id,
                tool_name=tool_name,
                requested_by_source=source_type,
                arguments_json=arguments,
                status="blocked",
                reason=f"Untrusted source '{source_type}' is prohibited from authorizing tool '{tool_name}'.",
            )
            db.add(rec)
            db.add(AuditLog(event_type="tool_activity", severity="warning", actor=actor, scan_id=scan_id, message=rec.reason, details={"tool": tool_name, "source_type": source_type}))
            db.commit()
            db.refresh(rec)
            return rec

        valid, msg = self._validate_args(arguments, perm.allowed_args_schema)
        if not valid:
            rec = ToolExecution(
                scan_id=scan_id,
                tool_name=tool_name,
                requested_by_source=source_type,
                arguments_json=arguments,
                status="invalid_args",
                reason=msg,
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)
            return rec

        if perm.requires_human_approval or perm.permission_tier == "action_taking":
            rec = ToolExecution(
                scan_id=scan_id,
                tool_name=tool_name,
                requested_by_source=source_type,
                arguments_json=arguments,
                status="pending_approval",
                reason=f"Action-taking tool '{tool_name}' requires explicit human approval before execution.",
            )
            db.add(rec)
            db.add(AuditLog(event_type="tool_activity", severity="info", actor=actor, scan_id=scan_id, message=rec.reason, details={"tool": tool_name}))
            db.commit()
            db.refresh(rec)
            return rec

        output = self._execute_sandboxed_demo_tool(tool_name, arguments)
        rec = ToolExecution(
            scan_id=scan_id,
            tool_name=tool_name,
            requested_by_source=source_type,
            arguments_json=arguments,
            status="executed",
            reason=f"Read-only allowlisted tool '{tool_name}' executed in sandboxed demonstration environment.",
            output_json=output,
        )
        db.add(rec)
        db.add(AuditLog(event_type="tool_activity", severity="info", actor=actor, scan_id=scan_id, message=rec.reason, details={"tool": tool_name}))
        db.commit()
        db.refresh(rec)
        return rec

    def approve_tool_execution(self, db: Session, execution_id: str, approver: str, approve: bool) -> Optional[ToolExecution]:
        rec = db.query(ToolExecution).filter(ToolExecution.id == execution_id).first()
        if not rec or rec.status != "pending_approval":
            return rec
        rec.approved_by = approver
        rec.approved_at = datetime.now(timezone.utc)
        if approve:
            rec.status = "executed"
            rec.reason = f"Approved by '{approver}' and executed in sandboxed demonstration environment."
            rec.output_json = self._execute_sandboxed_demo_tool(rec.tool_name, rec.arguments_json)
        else:
            rec.status = "rejected"
            rec.reason = f"Rejected by '{approver}'."
        db.add(AuditLog(event_type="tool_activity", severity="info", actor=approver, scan_id=rec.scan_id, message=rec.reason, details={"execution_id": execution_id, "approved": approve}))
        db.commit()
        db.refresh(rec)
        return rec
