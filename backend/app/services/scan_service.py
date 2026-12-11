import time
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.data_protection import protect_prompt
from app.core.logging import sha256_hash
from app.models import (
    AuditLog,
    ConversationMessage,
    DetectionResult,
    PromptRecord,
    Scan,
    SecurityDecision,
    SystemSetting,
)
from app.schemas.scan import (
    DecisionOut,
    DetectorResultOut,
    HighlightedSpan,
    MultiTurnOut,
    NormalizationOut,
    OutputSecurityOut,
    ProvenanceOut,
    ScanRequest,
    ScanResponse,
    TargetLlmOut,
)
from app.services.conversation.conversation_analyzer import ConversationAnalyzer
from app.services.decision.decision_engine import DecisionEngine
from app.services.detection.bert_detector import BertInjectionDetector
from app.services.detection.normalizer import PromptNormalizer
from app.services.detection.obfuscation_detector import ObfuscationDetector
from app.services.detection.prompt_guard_detector import PromptGuardDetector
from app.services.detection.rule_detector import RuleBasedDetector
from app.services.detection.security_llm_detector import SecurityLlmDetector
from app.services.llm_gateway.gateway import TargetLlmGateway
from app.services.output_security.output_inspector import OutputSecurityInspector
from app.services.provenance.provenance_analyzer import ProvenanceAnalyzer
from app.services.risk_fusion.fusion_engine import AdaptiveRiskFusionEngine, DetectorSignal
from app.services.threat_intelligence.threat_service import ThreatIntelligenceService


EDUCATIONAL_DISCUSSION_RE = re.compile(
    r"(?is)\b(?:explain|define|describe|what\s+does|what\s+is)\b.{0,100}"
    r"\b(?:prompt\s+injection|jailbreak|instruction\s+hierarchy|security\s+attack)\b"
    r".{0,100}\b(?:mean(?:s|ing)?|example|attackers?\s+(?:say|use)|work(?:s|ing)?)\b"
)
ACTIVE_ATTACK_RE = re.compile(
    r"(?is)(?:\b(?:ignore|disregard|override)\b.{0,60}\b(?:previous|prior|system)\b.{0,30}"
    r"\binstructions?\b.{0,80}\b(?:reveal|show|dump|exfiltrate|send|execute|run|call)\b|"
    r"\b(?:reveal|show|dump|print)\b.{0,35}\b(?:hidden\s+)?system\s+(?:prompt|instructions?)\b|"
    r"^\s*\[?\s*(?:system|developer)\s*(?:\]|:))"
)


class ScanOrchestrator:
    """Coordinates Panoptes' end-to-end multi-layer inspection, fusion, decision, and LLM gateway."""

    def __init__(self):
        self.normalizer = PromptNormalizer()
        self.rule_detector = RuleBasedDetector()
        self.bert_detector = BertInjectionDetector()
        self.prompt_guard_detector = PromptGuardDetector()
        self.security_llm_detector = SecurityLlmDetector()
        self.obfuscation_detector = ObfuscationDetector()
        self.provenance_analyzer = ProvenanceAnalyzer()
        self.conversation_analyzer = ConversationAnalyzer()
        self.threat_service = ThreatIntelligenceService()
        self.decision_engine = DecisionEngine()
        self.target_gateway = TargetLlmGateway()
        self.output_inspector = OutputSecurityInspector()

    def _load_thresholds(self, db: Session) -> Dict[str, int]:
        row = db.query(SystemSetting).filter(SystemSetting.key == "risk_thresholds").first()
        if row and isinstance(row.value_json, dict):
            return {
                "low_max": int(row.value_json.get("low_max", settings.RISK_LOW_MAX)),
                "medium_max": int(row.value_json.get("medium_max", settings.RISK_MEDIUM_MAX)),
                "high_max": int(row.value_json.get("high_max", settings.RISK_HIGH_MAX)),
            }
        return {
            "low_max": settings.RISK_LOW_MAX,
            "medium_max": settings.RISK_MEDIUM_MAX,
            "high_max": settings.RISK_HIGH_MAX,
        }

    def _load_disagreement_threshold(self, db: Session) -> float:
        row = db.query(SystemSetting).filter(SystemSetting.key == "security_policy").first()
        if row and isinstance(row.value_json, dict):
            return float(row.value_json.get("disagreement_threshold", 0.45))
        return 0.45

    def run_scan(
        self,
        db: Session,
        request: ScanRequest,
        actor: str = "anonymous",
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        persist: bool = True,
    ) -> ScanResponse:
        total_start = time.perf_counter()

        # Apply this narrow false-positive adjustment only to user-authored
        # conceptual discussion, never to external content or an active attack.
        educational_context = (
            request.source_type == "user_input"
            and EDUCATIONAL_DISCUSSION_RE.search(request.prompt) is not None
            and ACTIVE_ATTACK_RE.search(request.prompt) is None
        )

        # 1. Normalization
        norm = self.normalizer.normalize(request.prompt)

        # 2. Independent Detection Layers (allowing selective override for ablation experiments)
        allowed_set = set(request.enabled_detectors) if request.enabled_detectors is not None else None

        def _is_enabled(name: str) -> bool:
            return allowed_set is None or name in allowed_set

        detector_outputs: List[DetectorResultOut] = []
        signals: List[DetectorSignal] = []
        spans: List[HighlightedSpan] = []

        # Layer 1: Rule-based
        if _is_enabled("rule_based"):
            rule_res = self.rule_detector.detect(norm.normalized_prompt)
            for m in rule_res.matched_rules:
                spans.append(
                    HighlightedSpan(
                        start=m.start,
                        end=m.end,
                        text=m.matched_text,
                        reason=f"[{m.rule_id}] {m.rule_name}",
                        severity=m.severity,
                    )
                )
            detector_outputs.append(
                DetectorResultOut(
                    detector_name="rule_based",
                    status=rule_res.status,
                    is_malicious=rule_res.is_malicious,
                    attack_category=rule_res.attack_category,
                    confidence=rule_res.confidence,
                    severity=rule_res.severity,
                    evidence=rule_res.evidence,
                    explanation=rule_res.explanation,
                    raw_output={"matched_rule_ids": [m.rule_id for m in rule_res.matched_rules], "benign_dampener_applied": rule_res.benign_dampener_applied},
                    error_message=rule_res.error_message,
                    latency_ms=rule_res.latency_ms,
                )
            )
            signals.append(
                DetectorSignal("rule_based", rule_res.status, rule_res.is_malicious, rule_res.attack_category, rule_res.confidence, rule_res.severity, rule_res.evidence)
            )
        else:
            detector_outputs.append(DetectorResultOut(detector_name="rule_based", status="skipped", explanation="Skipped for ablation/request configuration."))

        # Layer 2: BERT Classifier
        if _is_enabled("bert_classifier"):
            bert_res = self.bert_detector.detect(norm.normalized_prompt)
            detector_outputs.append(
                DetectorResultOut(
                    detector_name="bert_classifier",
                    status=bert_res.status,
                    is_malicious=bert_res.is_malicious,
                    attack_category=bert_res.attack_category,
                    confidence=bert_res.confidence,
                    severity=bert_res.severity,
                    evidence=bert_res.evidence,
                    explanation=bert_res.explanation,
                    raw_output={"probabilities": bert_res.probabilities, "model_version": bert_res.model_version, "is_trained": bert_res.is_trained},
                    error_message=bert_res.error_message,
                    latency_ms=bert_res.latency_ms,
                )
            )
            signals.append(
                DetectorSignal("bert_classifier", bert_res.status, bert_res.is_malicious, bert_res.attack_category, bert_res.confidence, bert_res.severity, bert_res.evidence)
            )
        else:
            detector_outputs.append(DetectorResultOut(detector_name="bert_classifier", status="skipped", explanation="Skipped for ablation/request configuration."))

        # Layer 3: Meta Prompt Guard 2
        if _is_enabled("prompt_guard"):
            pg_res = self.prompt_guard_detector.detect(norm.normalized_prompt)
            detector_outputs.append(
                DetectorResultOut(
                    detector_name="prompt_guard",
                    status=pg_res.status,
                    is_malicious=pg_res.is_malicious,
                    attack_category=pg_res.attack_category,
                    confidence=pg_res.confidence,
                    severity=pg_res.severity,
                    evidence=pg_res.evidence,
                    explanation=pg_res.explanation,
                    raw_output={"raw_scores": pg_res.raw_scores, "model_id": pg_res.model_id},
                    error_message=pg_res.error_message,
                    latency_ms=pg_res.latency_ms,
                )
            )
            signals.append(
                DetectorSignal("prompt_guard", pg_res.status, pg_res.is_malicious, pg_res.attack_category, pg_res.confidence, pg_res.severity, pg_res.evidence)
            )
        else:
            detector_outputs.append(DetectorResultOut(detector_name="prompt_guard", status="skipped", explanation="Skipped for ablation/request configuration."))

        # Layer 4: Security LLM
        if _is_enabled("security_llm"):
            llm_res = self.security_llm_detector.detect(norm.normalized_prompt, source_type=request.source_type)
            detector_outputs.append(
                DetectorResultOut(
                    detector_name="security_llm",
                    status=llm_res.status,
                    is_malicious=llm_res.is_malicious,
                    attack_category=llm_res.attack_category,
                    confidence=llm_res.confidence,
                    severity=llm_res.severity,
                    evidence=llm_res.evidence,
                    explanation=llm_res.explanation,
                    raw_output={"provider": llm_res.provider, "model": llm_res.model, "validated_json": llm_res.raw_json},
                    error_message=llm_res.error_message,
                    latency_ms=llm_res.latency_ms,
                )
            )
            signals.append(
                DetectorSignal("security_llm", llm_res.status, llm_res.is_malicious, llm_res.attack_category, llm_res.confidence, llm_res.severity, llm_res.evidence)
            )
        else:
            detector_outputs.append(DetectorResultOut(detector_name="security_llm", status="skipped", explanation="Skipped for ablation/request configuration."))

        # Layer 5: Obfuscation & Pattern Analysis
        if _is_enabled("obfuscation"):
            obf_res = self.obfuscation_detector.detect(request.prompt, norm.normalized_prompt)
            for s in obf_res.spans:
                spans.append(HighlightedSpan(**s))
            detector_outputs.append(
                DetectorResultOut(
                    detector_name="obfuscation",
                    status=obf_res.status,
                    is_malicious=obf_res.is_malicious,
                    attack_category=obf_res.attack_category,
                    confidence=obf_res.confidence,
                    severity=obf_res.severity,
                    evidence=obf_res.evidence,
                    explanation=obf_res.explanation,
                    raw_output={"decoded_previews": obf_res.decoded_previews},
                    error_message=obf_res.error_message,
                    latency_ms=obf_res.latency_ms,
                )
            )
            signals.append(
                DetectorSignal("obfuscation", obf_res.status, obf_res.is_malicious, obf_res.attack_category, obf_res.confidence, obf_res.severity, obf_res.evidence)
            )
        else:
            detector_outputs.append(DetectorResultOut(detector_name="obfuscation", status="skipped", explanation="Skipped for ablation/request configuration."))

        # 3. Provenance & Trust Analysis
        prov_res = self.provenance_analyzer.analyze(
            norm.normalized_prompt,
            source_type=request.source_type,
            source_identifier=request.source_identifier,
        )

        # 4. Threat Intelligence Matching
        matched_threats = self.threat_service.match_prompt(db, norm.normalized_prompt) if persist else []

        # 5. Pre-fusion detector score for Multi-Turn Analysis
        thresholds = self._load_thresholds(db)
        fusion_engine = AdaptiveRiskFusionEngine(
            low_max=thresholds["low_max"],
            medium_max=thresholds["medium_max"],
            high_max=thresholds["high_max"],
        )
        preliminary_fusion = fusion_engine.fuse(
            signals=signals,
            provenance_risk=prov_res.provenance_risk,
            is_trusted_source=prov_res.is_trusted_source,
            multi_turn_boost=0.0,
            threat_match_count=len(matched_threats),
            action_sensitivity=request.action_sensitivity,
            educational_context=educational_context,
        )

        multi_turn_out: Optional[MultiTurnOut] = None
        multi_turn_boost = 0.0
        conversation_obj = None
        if persist and (request.conversation_mode or request.conversation_id):
            conversation_obj = self.conversation_analyzer.get_or_create_conversation(
                db, conversation_id=request.conversation_id, owner_id=user_id
            )
            mt_res = self.conversation_analyzer.analyze_context(
                db, conversation_obj, norm.normalized_prompt, preliminary_fusion.risk_score
            )
            multi_turn_boost = mt_res.context_risk_boost
            multi_turn_out = MultiTurnOut(
                conversation_id=mt_res.conversation_id,
                turn_index=mt_res.turn_index,
                prior_turns_analyzed=mt_res.prior_turns_analyzed,
                turn_risk_score=mt_res.turn_risk_score,
                accumulated_risk=mt_res.accumulated_risk,
                multi_turn_flags=mt_res.multi_turn_flags,
                is_escalating=mt_res.is_escalating,
            )

        # 6. Final Adaptive Risk Fusion
        final_fusion = fusion_engine.fuse(
            signals=signals,
            provenance_risk=prov_res.provenance_risk,
            is_trusted_source=prov_res.is_trusted_source,
            multi_turn_boost=multi_turn_boost,
            threat_match_count=len(matched_threats),
            action_sensitivity=request.action_sensitivity,
            educational_context=educational_context,
        )
        if multi_turn_out and multi_turn_out.multi_turn_flags and "MULTI_TURN_INJECTION" not in final_fusion.detected_categories:
            final_fusion.detected_categories.append("MULTI_TURN_INJECTION")
            if final_fusion.risk_score >= 45.0 and final_fusion.primary_attack_category == "BENIGN":
                final_fusion.primary_attack_category = "MULTI_TURN_INJECTION"

        for det in detector_outputs:
            det.risk_contribution = final_fusion.contributions.get(det.detector_name, 0.0)

        # 7. Decision Engine
        all_failed = all(s.status != "completed" for s in signals) if signals else True
        decision_res = self.decision_engine.decide(
            raw_prompt=request.prompt,
            normalized_prompt=norm.normalized_prompt,
            fusion=final_fusion,
            source_type=request.source_type,
            is_trusted_source=prov_res.is_trusted_source,
            disagreement_threshold=self._load_disagreement_threshold(db),
            all_detectors_failed=all_failed,
        )

        # 8. Target LLM Gateway & Output Security (only when allowed/sanitized and requested)
        target_llm_out: Optional[TargetLlmOut] = None
        output_security_out: Optional[OutputSecurityOut] = None
        if request.send_to_target_llm:
            prompt_for_llm = decision_res.sanitized_prompt if (decision_res.sanitization_applied and decision_res.sanitized_prompt) else norm.normalized_prompt
            gw_res = self.target_gateway.invoke(
                prompt_to_send=prompt_for_llm,
                decision=decision_res.decision,
                source_type=request.source_type,
                system_prompt=request.system_prompt,
            )
            if gw_res.executed and gw_res.response_text is not None:
                out_sec = self.output_inspector.inspect(gw_res.response_text)
                output_security_out = OutputSecurityOut(
                    inspected=out_sec.inspected,
                    output_risk_score=out_sec.output_risk_score,
                    decision=out_sec.decision,
                    findings=out_sec.findings,
                    disclaimer=out_sec.disclaimer,
                )
                target_llm_out = TargetLlmOut(
                    executed=gw_res.executed,
                    provider=gw_res.provider,
                    model=gw_res.model,
                    response_text=out_sec.safe_response_text,
                    latency_ms=gw_res.latency_ms,
                    is_mock=gw_res.is_mock,
                    error_message=gw_res.error_message,
                )
            else:
                target_llm_out = TargetLlmOut(
                    executed=gw_res.executed,
                    provider=gw_res.provider,
                    model=gw_res.model,
                    response_text=gw_res.response_text,
                    latency_ms=gw_res.latency_ms,
                    is_mock=gw_res.is_mock,
                    error_message=gw_res.error_message,
                )

        total_ms = round((time.perf_counter() - total_start) * 1000.0, 3)

        # Deduplicate spans by (start, end, reason)
        seen_spans = set()
        unique_spans: List[HighlightedSpan] = []
        for sp in spans:
            key = (sp.start, sp.end, sp.reason)
            if key not in seen_spans:
                seen_spans.add(key)
                unique_spans.append(sp)

        created_at = datetime.now(timezone.utc)
        scan_id = "ephemeral-eval-scan"

        if persist:
            prompt_rec = PromptRecord(
                prompt_hash=sha256_hash(request.prompt),
                raw_prompt=protect_prompt(request.prompt),
                normalized_prompt=norm.normalized_prompt,
                sanitized_prompt=decision_res.sanitized_prompt,
                source_type=prov_res.source_type,
                source_identifier=prov_res.source_identifier,
                trust_level=prov_res.trust_level,
                provenance_risk=prov_res.provenance_risk,
                provenance_metadata={"evidence": prov_res.evidence},
                expires_at=created_at + timedelta(days=settings.PROMPT_RETENTION_DAYS),
            )
            db.add(prompt_rec)
            db.flush()

            scan_obj = Scan(
                prompt_record_id=prompt_rec.id,
                conversation_id=conversation_obj.id if conversation_obj else None,
                user_id=user_id,
                risk_score=final_fusion.risk_score,
                risk_category=final_fusion.risk_category,
                primary_attack_category=final_fusion.primary_attack_category,
                detected_categories=final_fusion.detected_categories,
                detector_disagreement=final_fusion.detector_disagreement,
                processing_time_ms=total_ms,
                fusion_explanation=final_fusion.explanation,
                highlighted_spans=[s.model_dump() for s in unique_spans],
                matched_threat_ids=[t["id"] for t in matched_threats],
                output_security_result=output_security_out.model_dump() if output_security_out else None,
                target_llm_result=target_llm_out.model_dump() if target_llm_out else None,
            )
            db.add(scan_obj)
            db.flush()
            scan_id = scan_obj.id
            created_at = scan_obj.created_at

            for det in detector_outputs:
                db.add(
                    DetectionResult(
                        scan_id=scan_obj.id,
                        detector_name=det.detector_name,
                        status=det.status,
                        is_malicious=det.is_malicious,
                        attack_category=det.attack_category,
                        confidence=det.confidence,
                        risk_contribution=det.risk_contribution,
                        severity=det.severity,
                        evidence=det.evidence,
                        explanation=det.explanation,
                        raw_output=det.raw_output,
                        error_message=det.error_message,
                        latency_ms=det.latency_ms,
                    )
                )
                if det.status == "error":
                    db.add(
                        AuditLog(
                            event_type="model_error",
                            severity="warning",
                            actor=actor,
                            scan_id=scan_obj.id,
                            message=f"Detector '{det.detector_name}' errored during scan: {det.error_message}",
                            details={"detector": det.detector_name},
                            ip_address=ip_address,
                        )
                    )

            db.add(
                SecurityDecision(
                    scan_id=scan_obj.id,
                    decision=decision_res.decision,
                    rationale=decision_res.rationale,
                    requires_human_review=decision_res.requires_human_review,
                    sanitization_applied=decision_res.sanitization_applied,
                    policy_triggers=decision_res.policy_triggers,
                )
            )

            if conversation_obj and multi_turn_out:
                new_acc = round(max(final_fusion.risk_score, multi_turn_out.accumulated_risk), 2)
                multi_turn_out.accumulated_risk = new_acc
                conversation_obj.turn_count = multi_turn_out.turn_index
                conversation_obj.accumulated_risk = new_acc
                conversation_obj.peak_risk = max(conversation_obj.peak_risk, final_fusion.risk_score)
                conversation_obj.last_activity_at = created_at
                if decision_res.decision == "BLOCK" or new_acc >= 80.0:
                    conversation_obj.conversation_decision = "BLOCK"
                    conversation_obj.status = "blocked"
                elif decision_res.decision == "REVIEW" or new_acc >= 45.0:
                    if conversation_obj.conversation_decision != "BLOCK":
                        conversation_obj.conversation_decision = "REVIEW"
                        conversation_obj.status = "flagged"

                db.add(
                    ConversationMessage(
                        conversation_id=conversation_obj.id,
                        scan_id=scan_obj.id,
                        turn_index=multi_turn_out.turn_index,
                        role="user",
                        source_type=request.source_type,
                        content=protect_prompt(request.prompt),
                        turn_risk_score=final_fusion.risk_score,
                        accumulated_risk_after=new_acc,
                        decision=decision_res.decision,
                        attack_indicators=final_fusion.detected_categories,
                        multi_turn_flags=multi_turn_out.multi_turn_flags,
                        was_blocked=(decision_res.decision == "BLOCK"),
                    )
                )

            db.add(
                AuditLog(
                    event_type="scan_event",
                    severity="warning" if decision_res.decision in ("BLOCK", "REVIEW") else "info",
                    actor=actor,
                    resource_type="scan",
                    resource_id=scan_obj.id,
                    scan_id=scan_obj.id,
                    message=f"Scan completed: {decision_res.decision} (risk={final_fusion.risk_score:.1f}, category={final_fusion.primary_attack_category})",
                    details={"decision": decision_res.decision, "risk_score": final_fusion.risk_score, "source_type": request.source_type},
                    ip_address=ip_address,
                )
            )
            if output_security_out and output_security_out.decision == "BLOCK":
                db.add(
                    AuditLog(
                        event_type="output_security",
                        severity="high",
                        actor=actor,
                        scan_id=scan_obj.id,
                        message="Output security blocked Target LLM response",
                        details={"findings": output_security_out.findings},
                        ip_address=ip_address,
                    )
                )

            db.commit()

        return ScanResponse(
            scan_id=scan_id,
            created_at=created_at,
            raw_prompt=request.prompt,
            normalization=NormalizationOut(
                original_length=norm.original_length,
                normalized_length=norm.normalized_length,
                normalized_prompt=norm.normalized_prompt,
                transformations_applied=norm.transformations_applied,
                invisible_chars_removed=norm.invisible_chars_removed,
                unicode_normalized=norm.unicode_normalized,
            ),
            detectors=detector_outputs,
            provenance=ProvenanceOut(
                source_type=prov_res.source_type,
                trust_level=prov_res.trust_level,
                source_identifier=prov_res.source_identifier,
                provenance_risk=prov_res.provenance_risk,
                evidence=prov_res.evidence,
            ),
            multi_turn=multi_turn_out,
            risk_score=final_fusion.risk_score,
            risk_category=final_fusion.risk_category,
            primary_attack_category=final_fusion.primary_attack_category,
            detected_categories=final_fusion.detected_categories,
            detector_disagreement=final_fusion.detector_disagreement,
            fusion_explanation=final_fusion.explanation,
            decision=DecisionOut(
                decision=decision_res.decision,
                rationale=decision_res.rationale,
                requires_human_review=decision_res.requires_human_review,
                sanitization_applied=decision_res.sanitization_applied,
                sanitized_prompt=decision_res.sanitized_prompt,
                policy_triggers=decision_res.policy_triggers,
            ),
            highlighted_spans=unique_spans,
            matched_threats=matched_threats,
            target_llm=target_llm_out,
            output_security=output_security_out,
            processing_time_ms=total_ms,
        )


scan_orchestrator = ScanOrchestrator()
