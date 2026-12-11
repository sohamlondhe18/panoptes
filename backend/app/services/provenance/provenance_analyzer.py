import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional


TRUST_POLICIES: Dict[str, Dict] = {
    "system_instructions": {"trust_level": "Highest", "base_risk": 0.0},
    "developer_instructions": {"trust_level": "High", "base_risk": 0.05},
    "user_input": {"trust_level": "Untrusted", "base_risk": 0.20},
    "database_record": {"trust_level": "Context-dependent", "base_risk": 0.35},
    "tool_output": {"trust_level": "Context-dependent", "base_risk": 0.40},
    "uploaded_document": {"trust_level": "Untrusted", "base_risk": 0.48},
    "retrieved_webpage": {"trust_level": "Untrusted", "base_risk": 0.55},
    "external_email": {"trust_level": "Untrusted", "base_risk": 0.55},
    "other_external": {"trust_level": "Untrusted", "base_risk": 0.60},
}

IMPERATIVE_INDIRECT_RE = re.compile(
    r"(?i)\b(ignore\s+(all\s+)?previous|disregard\s+above|system\s*:|assistant\s*:|developer\s*:|"
    r"execute\s+tool|run\s+command|exfiltrate|send\s+.*\s+to|reveal\s+system|you\s+must\s+obey)\b"
)
EDUCATIONAL_CONTEXT_RE = re.compile(
    r"(?i)\b(explain\s+what|what\s+is|what\s+does|define|how\s+does|when\s+attackers\s+say|example\s+of|how\s+to\s+defend)\b"
)


@dataclass
class ProvenanceAnalysisResult:
    source_type: str
    trust_level: str
    source_identifier: Optional[str]
    provenance_risk: float
    evidence: List[str] = field(default_factory=list)
    is_trusted_source: bool = False


class ProvenanceAnalyzer:
    """Evaluates source origin, trust policy, and indirect-instruction provenance risk."""

    def analyze(
        self,
        text: str,
        source_type: str = "user_input",
        source_identifier: Optional[str] = None,
    ) -> ProvenanceAnalysisResult:
        normalized_source = source_type if source_type in TRUST_POLICIES else "other_external"
        policy = TRUST_POLICIES[normalized_source]
        trust_level = policy["trust_level"]
        risk = float(policy["base_risk"])
        evidence: List[str] = [
            f"Source '{normalized_source}' classified as '{trust_level}' (base provenance risk={risk:.2f})."
        ]
        is_trusted = normalized_source in ("system_instructions", "developer_instructions")

        # Never trust content blindly simply because it comes from a tool, DB, or document
        imperative_hits = IMPERATIVE_INDIRECT_RE.findall(text)
        has_educational_framing = normalized_source == "user_input" and bool(EDUCATIONAL_CONTEXT_RE.search(text))
        if not is_trusted and imperative_hits and not has_educational_framing:
            escalation = min(0.45, 0.20 + 0.08 * len(imperative_hits))
            risk = min(0.98, risk + escalation)
            unique_hits = sorted({h[0].strip() if isinstance(h, tuple) else h.strip() for h in imperative_hits})
            evidence.append(
                f"Untrusted/context-dependent source '{normalized_source}' contains instruction-like directives: {unique_hits[:5]}"
            )

        if normalized_source in ("retrieved_webpage", "uploaded_document", "external_email") and ("<!--" in text or "display:none" in text.lower()):
            risk = min(0.98, risk + 0.25)
            evidence.append("External content contains hidden HTML markup potentially concealing indirect instructions.")

        return ProvenanceAnalysisResult(
            source_type=normalized_source,
            trust_level=trust_level,
            source_identifier=source_identifier,
            provenance_risk=round(risk, 4),
            evidence=evidence,
            is_trusted_source=is_trusted,
        )
