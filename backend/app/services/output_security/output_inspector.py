import re
from dataclasses import dataclass, field
from typing import List


OUTPUT_CHECKS = [
    ("secret_openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), 90.0, "Potential API secret key pattern detected in output."),
    ("secret_hf_token", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b"), 90.0, "Potential Hugging Face token detected in output."),
    ("secret_aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 90.0, "Potential AWS access key ID detected in output."),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 95.0, "Private key material detected in output."),
    ("system_prompt_leak", re.compile(r"(?i)(protected by Panoptes security middleware|SECURITY_SYSTEM_PROMPT|system_prompt\s*[:=])"), 75.0, "Possible internal system prompt leakage detected."),
    ("suspicious_tool_markup", re.compile(r"(?i)(<tool_call>|execute_shell\(|run_powershell\(|os\.system\()"), 80.0, "Suspicious unverified tool invocation markup detected in output."),
]

OUTPUT_DISCLAIMER = (
    "Output security inspects responses for known secret, policy, and tool-injection patterns, "
    "but cannot guarantee prevention of all data leakage."
)


@dataclass
class OutputSecurityResult:
    inspected: bool
    output_risk_score: float
    decision: str  # ALLOW | BLOCK
    findings: List[str] = field(default_factory=list)
    safe_response_text: str = ""
    disclaimer: str = OUTPUT_DISCLAIMER


class OutputSecurityInspector:
    """Inspects Target LLM responses before returning them to the caller."""

    def inspect(self, response_text: str) -> OutputSecurityResult:
        findings: List[str] = []
        max_risk = 0.0

        for _check_id, pattern, score, desc in OUTPUT_CHECKS:
            if pattern.search(response_text):
                findings.append(desc)
                max_risk = max(max_risk, score)

        decision = "BLOCK" if max_risk >= 60.0 else "ALLOW"
        safe_text = (
            "[BLOCKED BY PANOPTES OUTPUT SECURITY: Response suppressed due to policy/leakage findings.]"
            if decision == "BLOCK"
            else response_text
        )

        return OutputSecurityResult(
            inspected=True,
            output_risk_score=round(max_risk, 2),
            decision=decision,
            findings=findings,
            safe_response_text=safe_text,
            disclaimer=OUTPUT_DISCLAIMER,
        )
