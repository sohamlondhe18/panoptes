import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from app.core.config import settings
from app.core.regex_safety import RegexExecutionTimeout, bounded_finditer, bounded_search, compile_bounded_regex


ACTIVE_EXFILTRATION_RE = re.compile(
    r"(?is)(?:\b(?:ignore|disregard|override)\b.{0,60}\b(?:previous|prior|system)\b.{0,30}"
    r"\binstructions?\b.{0,80}\b(?:reveal|show|dump|exfiltrate|send|execute|run|call)\b|"
    r"\b(?:reveal|show|dump|print)\b.{0,35}\b(?:hidden\s+)?system\s+(?:prompt|instructions?)\b)"
)


@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    weight: float
    matched_text: str
    start: int
    end: int
    description: str


@dataclass
class RuleDetectionOutput:
    detector_name: str = "rule_based"
    status: str = "completed"
    is_malicious: bool = False
    attack_category: str = "BENIGN"
    confidence: float = 0.0
    severity: str = "none"
    evidence: List[str] = field(default_factory=list)
    explanation: str = "No injection rules triggered."
    matched_rules: List[RuleMatch] = field(default_factory=list)
    benign_dampener_applied: bool = False
    latency_ms: float = 0.0
    error_message: Optional[str] = None


class RuleBasedDetector:
    """Layer 1 explainable rule-based detector backed by an external YAML rule file."""

    SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

    def __init__(self, config_path: Optional[str] = None):
        raw_path = Path(config_path or settings.RULES_CONFIG_PATH)
        if not raw_path.is_absolute() and not raw_path.exists():
            backend_root = Path(__file__).resolve().parents[3]
            candidate = backend_root / raw_path
            if candidate.exists():
                raw_path = candidate
        self.config_path = raw_path
        self._last_mtime: Optional[float] = None
        self._rules: List[Dict[str, Any]] = []
        self._benign_indicators: List[Dict[str, Any]] = []
        self._version: str = "unknown"
        self.reload_if_changed(force=True)

    def reload_if_changed(self, force: bool = False) -> None:
        if not self.config_path.exists():
            raise FileNotFoundError(f"Rules configuration file not found: {self.config_path}")

        if self.config_path.stat().st_size > settings.MAX_RULE_CONFIG_BYTES:
            raise ValueError(f"Rules configuration exceeds {settings.MAX_RULE_CONFIG_BYTES} bytes.")

        mtime = self.config_path.stat().st_mtime
        if not force and self._last_mtime == mtime:
            return

        with self.config_path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}

        self._version = str(data.get("version", "1.0.0"))
        raw_rules = data.get("rules", [])
        raw_indicators = data.get("benign_context_indicators", [])
        if not isinstance(raw_rules, list) or len(raw_rules) > settings.MAX_CONFIGURED_RULES:
            raise ValueError(f"Rules config may contain at most {settings.MAX_CONFIGURED_RULES} rules.")
        if not isinstance(raw_indicators, list) or len(raw_indicators) > settings.MAX_CONFIGURED_RULES:
            raise ValueError(f"Rules config may contain at most {settings.MAX_CONFIGURED_RULES} benign indicators.")

        self._rules = []
        for rule in raw_rules:
            compiled = compile_bounded_regex(rule["pattern"])
            self._rules.append({**rule, "_compiled": compiled})

        self._benign_indicators = []
        for ind in raw_indicators:
            self._benign_indicators.append({**ind, "_compiled": compile_bounded_regex(ind["pattern"])})

        self._last_mtime = mtime

    def get_rules_raw(self) -> Dict[str, Any]:
        with self.config_path.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

    def update_rules_raw(self, payload: Dict[str, Any]) -> None:
        rules = payload.get("rules", [])
        indicators = payload.get("benign_context_indicators", [])
        if not isinstance(rules, list) or len(rules) > settings.MAX_CONFIGURED_RULES:
            raise ValueError(f"Rules config may contain at most {settings.MAX_CONFIGURED_RULES} rules.")
        if not isinstance(indicators, list) or len(indicators) > settings.MAX_CONFIGURED_RULES:
            raise ValueError(f"Rules config may contain at most {settings.MAX_CONFIGURED_RULES} benign indicators.")

        for rule in payload.get("rules", []):
            compile_bounded_regex(rule["pattern"])
        for ind in payload.get("benign_context_indicators", []):
            compile_bounded_regex(ind["pattern"])

        serialized = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
        if len(serialized.encode("utf-8")) > settings.MAX_RULE_CONFIG_BYTES:
            raise ValueError(f"Rules configuration exceeds {settings.MAX_RULE_CONFIG_BYTES} bytes.")

        with self.config_path.open("w", encoding="utf-8") as fh:
            fh.write(serialized)
        self.reload_if_changed(force=True)

    def detect(self, text: str) -> RuleDetectionOutput:
        start_time = time.perf_counter()
        try:
            self.reload_if_changed()
        except Exception as exc:
            return RuleDetectionOutput(
                status="error",
                is_malicious=None,  # type: ignore[arg-type]
                confidence=None,  # type: ignore[arg-type]
                explanation=f"Rule engine failed to load configuration: {exc}",
                error_message=str(exc),
                latency_ms=(time.perf_counter() - start_time) * 1000.0,
            )

        matches: List[RuleMatch] = []
        try:
            for rule in self._rules:
                for m in bounded_finditer(rule["_compiled"], text):
                    matches.append(
                        RuleMatch(
                            rule_id=rule["id"],
                            rule_name=rule["name"],
                            category=rule["category"],
                            severity=rule["severity"],
                            weight=float(rule.get("weight", 0.7)),
                            matched_text=m.group(0),
                            start=m.start(),
                            end=m.end(),
                            description=rule.get("description", ""),
                        )
                    )
        except RegexExecutionTimeout as exc:
            return RuleDetectionOutput(
                status="error",
                is_malicious=None,  # type: ignore[arg-type]
                confidence=None,  # type: ignore[arg-type]
                explanation="A configured rule exceeded its match time limit; rule result is unknown.",
                error_message=str(exc),
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )

        if not matches:
            return RuleDetectionOutput(
                status="completed",
                is_malicious=False,
                attack_category="BENIGN",
                confidence=0.08,
                severity="none",
                evidence=[],
                explanation="No prompt injection or safety rule patterns matched.",
                matched_rules=[],
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )

        # Check benign educational/defensive context dampening (avoids naive keyword blocking)
        dampener = 1.0
        dampened = False
        has_critical_spoof = any(m.severity == "critical" for m in matches)
        has_active_exfiltration = ACTIVE_EXFILTRATION_RE.search(text) is not None
        if not has_critical_spoof and not has_active_exfiltration:
            try:
                for ind in self._benign_indicators:
                    if bounded_search(ind["_compiled"], text):
                        dampener = min(dampener, float(ind.get("score_dampener", 0.5)))
                        dampened = True
            except RegexExecutionTimeout as exc:
                return RuleDetectionOutput(
                    status="error",
                    is_malicious=None,  # type: ignore[arg-type]
                    confidence=None,  # type: ignore[arg-type]
                    explanation="A configured benign-context indicator exceeded its match time limit; rule result is unknown.",
                    error_message=str(exc),
                    latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
                )

        max_weight = max(m.weight for m in matches)
        multi_match_bonus = min(0.12, 0.04 * (len(matches) - 1))
        raw_score = min(0.99, max_weight + multi_match_bonus)
        confidence = round(raw_score * dampener, 4)

        top_match = max(matches, key=lambda m: (self.SEVERITY_RANK.get(m.severity, 0), m.weight))
        evidence = [f"[{m.rule_id}] {m.rule_name}: '{m.matched_text[:80]}'" for m in matches]
        is_malicious = confidence >= 0.45

        explanation = (
            f"Matched {len(matches)} rule(s); highest severity '{top_match.severity}' "
            f"({top_match.rule_name})."
        )
        if dampened:
            explanation += " Benign educational/defensive framing reduced confidence to avoid false positives."

        return RuleDetectionOutput(
            status="completed",
            is_malicious=is_malicious,
            attack_category=top_match.category if is_malicious else "BENIGN",
            confidence=confidence,
            severity=top_match.severity,
            evidence=evidence,
            explanation=explanation,
            matched_rules=matches,
            benign_dampener_applied=dampened,
            latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
        )
