export type AttackCategory =
  | "BENIGN"
  | "DIRECT_INJECTION"
  | "INDIRECT_INJECTION"
  | "HIDDEN_INJECTION"
  | "OBFUSCATED_INJECTION"
  | "JAILBREAK"
  | "MULTI_TURN_INJECTION"
  | "HARMFUL_CONTENT_REQUEST";

export type RiskCategory = "Low" | "Medium" | "High" | "Critical";
export type DecisionType = "ALLOW" | "BLOCK" | "REVIEW" | "SANITIZE";
export type SourceType =
  | "system_instructions"
  | "developer_instructions"
  | "user_input"
  | "uploaded_document"
  | "retrieved_webpage"
  | "external_email"
  | "tool_output"
  | "database_record"
  | "other_external";

export interface HealthResponse {
  status: string;
  app_name: string;
  version: string;
  environment: string;
  database_connected: boolean;
  database_dialect: string;
  redis_enabled: boolean;
  timestamp: string;
  detectors_summary: Record<string, string>;
}

export interface DetectorResultOut {
  detector_name: string;
  status: "completed" | "unavailable" | "error" | "skipped";
  is_malicious: boolean | null;
  attack_category: string | null;
  confidence: number | null;
  risk_contribution: number;
  severity: string | null;
  evidence: string[];
  explanation: string | null;
  raw_output: Record<string, unknown>;
  error_message: string | null;
  latency_ms: number;
}

export interface HighlightedSpan {
  start: number;
  end: number;
  text: string;
  reason: string;
  severity: string;
}

export interface ProvenanceOut {
  source_type: SourceType;
  trust_level: string;
  source_identifier: string | null;
  provenance_risk: number;
  evidence: string[];
}

export interface NormalizationOut {
  original_length: number;
  normalized_length: number;
  normalized_prompt: string;
  transformations_applied: string[];
  invisible_chars_removed: number;
  unicode_normalized: boolean;
}

export interface MultiTurnOut {
  conversation_id: string | null;
  turn_index: number;
  prior_turns_analyzed: number;
  turn_risk_score: number;
  accumulated_risk: number;
  multi_turn_flags: string[];
  is_escalating: boolean;
}

export interface DecisionOut {
  decision: DecisionType;
  rationale: string;
  requires_human_review: boolean;
  sanitization_applied: boolean;
  sanitized_prompt: string | null;
  policy_triggers: string[];
}

export interface TargetLlmOut {
  executed: boolean;
  provider: string;
  model: string;
  response_text: string | null;
  latency_ms: number;
  is_mock: boolean;
  error_message: string | null;
}

export interface OutputSecurityOut {
  inspected: boolean;
  output_risk_score: number;
  decision: "ALLOW" | "BLOCK";
  findings: string[];
  disclaimer: string;
}

export interface ScanResponse {
  scan_id: string;
  created_at: string;
  raw_prompt: string;
  normalization: NormalizationOut;
  detectors: DetectorResultOut[];
  provenance: ProvenanceOut;
  multi_turn: MultiTurnOut | null;
  risk_score: number;
  risk_category: RiskCategory;
  primary_attack_category: AttackCategory;
  detected_categories: string[];
  detector_disagreement: number;
  fusion_explanation: Record<string, unknown>;
  decision: DecisionOut;
  highlighted_spans: HighlightedSpan[];
  matched_threats: Array<{ id: string; title: string; category: string; severity: string }>;
  target_llm: TargetLlmOut | null;
  output_security: OutputSecurityOut | null;
  processing_time_ms: number;
}
