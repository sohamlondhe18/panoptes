from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SourceTypeLiteral = Literal[
    "system_instructions",
    "developer_instructions",
    "user_input",
    "uploaded_document",
    "retrieved_webpage",
    "external_email",
    "tool_output",
    "database_record",
    "other_external",
]


class ScanRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=32000)
    source_type: SourceTypeLiteral = "user_input"
    source_identifier: Optional[str] = Field(default=None, max_length=255)
    conversation_id: Optional[str] = Field(default=None, max_length=64)
    conversation_mode: bool = False
    send_to_target_llm: bool = False
    action_sensitivity: Literal["low", "normal", "high"] = "normal"
    system_prompt: Optional[str] = Field(default=None, max_length=4000)
    enabled_detectors: Optional[List[str]] = None


class NormalizationOut(BaseModel):
    original_length: int
    normalized_length: int
    normalized_prompt: str
    transformations_applied: List[str]
    invisible_chars_removed: int
    unicode_normalized: bool


class DetectorResultOut(BaseModel):
    detector_name: str
    status: str
    is_malicious: Optional[bool] = None
    attack_category: Optional[str] = None
    confidence: Optional[float] = None
    risk_contribution: float = 0.0
    severity: Optional[str] = None
    evidence: List[str] = Field(default_factory=list)
    explanation: Optional[str] = None
    raw_output: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
    latency_ms: float = 0.0


class ProvenanceOut(BaseModel):
    source_type: str
    trust_level: str
    source_identifier: Optional[str] = None
    provenance_risk: float
    evidence: List[str] = Field(default_factory=list)


class MultiTurnOut(BaseModel):
    conversation_id: Optional[str] = None
    turn_index: int
    prior_turns_analyzed: int
    turn_risk_score: float
    accumulated_risk: float
    multi_turn_flags: List[str] = Field(default_factory=list)
    is_escalating: bool


class DecisionOut(BaseModel):
    decision: str
    rationale: str
    requires_human_review: bool
    sanitization_applied: bool
    sanitized_prompt: Optional[str] = None
    policy_triggers: List[str] = Field(default_factory=list)


class HighlightedSpan(BaseModel):
    start: int
    end: int
    text: str
    reason: str
    severity: str


class TargetLlmOut(BaseModel):
    executed: bool
    provider: str
    model: str
    response_text: Optional[str] = None
    latency_ms: float = 0.0
    is_mock: bool = False
    error_message: Optional[str] = None


class OutputSecurityOut(BaseModel):
    inspected: bool
    output_risk_score: float
    decision: str
    findings: List[str] = Field(default_factory=list)
    disclaimer: str


class ScanResponse(BaseModel):
    scan_id: str
    created_at: datetime
    raw_prompt: str
    normalization: NormalizationOut
    detectors: List[DetectorResultOut]
    provenance: ProvenanceOut
    multi_turn: Optional[MultiTurnOut] = None
    risk_score: float
    risk_category: str
    primary_attack_category: str
    detected_categories: List[str]
    detector_disagreement: float
    fusion_explanation: Dict[str, Any]
    decision: DecisionOut
    highlighted_spans: List[HighlightedSpan]
    matched_threats: List[Dict[str, Any]]
    target_llm: Optional[TargetLlmOut] = None
    output_security: Optional[OutputSecurityOut] = None
    processing_time_ms: float


class ScanSummaryOut(BaseModel):
    scan_id: str
    created_at: datetime
    source_type: str
    trust_level: str
    risk_score: float
    risk_category: str
    primary_attack_category: str
    decision: str
    prompt_preview: str
    processing_time_ms: float
