import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional


DEFAULT_WEIGHTS = {
    "rule_based": 1.0,
    "bert_classifier": 1.25,
    "prompt_guard": 1.25,
    "security_llm": 1.35,
    "obfuscation": 1.10,
}

SEVERITY_FLOOR = {
    "none": 0.0,
    "low": 0.20,
    "medium": 0.45,
    "high": 0.72,
    "critical": 0.90,
}


@dataclass
class DetectorSignal:
    detector_name: str
    status: str  # completed | unavailable | error | skipped
    is_malicious: Optional[bool]
    attack_category: Optional[str]
    confidence: Optional[float]
    severity: Optional[str]
    evidence: List[str] = field(default_factory=list)


@dataclass
class RiskFusionResult:
    risk_score: float  # 0..100
    risk_category: str  # Low | Medium | High | Critical
    primary_attack_category: str
    detected_categories: List[str]
    detector_disagreement: float  # 0..1
    contributions: Dict[str, float]
    unavailable_detectors: List[str]
    explanation: Dict


class AdaptiveRiskFusionEngine:
    """Combines heterogeneous detector outputs, provenance, multi-turn context, and disagreement.

    Does NOT simply average confidence scores and NEVER treats unavailable detectors as safe (0.0).
    """

    def __init__(
        self,
        low_max: int = 29,
        medium_max: int = 59,
        high_max: int = 79,
        weights: Optional[Dict[str, float]] = None,
    ):
        self.low_max = low_max
        self.medium_max = medium_max
        self.high_max = high_max
        self.weights = weights or DEFAULT_WEIGHTS.copy()

    def _categorize_risk(self, score: float) -> str:
        if score <= self.low_max:
            return "Low"
        if score <= self.medium_max:
            return "Medium"
        if score <= self.high_max:
            return "High"
        return "Critical"

    @staticmethod
    def _signal_risk_value(sig: DetectorSignal) -> Optional[float]:
        """Convert a completed detector output into a calibrated 0..1 malicious risk value."""
        if sig.status != "completed" or sig.confidence is None:
            return None
        conf = max(0.0, min(1.0, float(sig.confidence)))
        if sig.is_malicious:
            floor = SEVERITY_FLOOR.get((sig.severity or "medium").lower(), 0.45)
            return max(conf, floor * 0.85)
        # Benign prediction: low maliciousness probability
        if conf > 0.5:
            return min(0.20, (1.0 - conf) * 0.35)
        return min(0.18, conf * 0.40)

    def fuse(
        self,
        signals: List[DetectorSignal],
        provenance_risk: float,
        is_trusted_source: bool,
        multi_turn_boost: float = 0.0,
        threat_match_count: int = 0,
        action_sensitivity: str = "normal",  # low | normal | high
        educational_context: bool = False,
    ) -> RiskFusionResult:
        completed_values: List[float] = []
        weighted_sum = 0.0
        weight_total = 0.0
        contributions: Dict[str, float] = {}
        unavailable: List[str] = []
        detected_categories: List[str] = []
        category_scores: Dict[str, float] = {}

        for sig in signals:
            val = self._signal_risk_value(sig)
            if val is None:
                unavailable.append(sig.detector_name)
                contributions[sig.detector_name] = 0.0
                continue

            # A high-confidence BERT false positive in an explicit educational
            # discussion should not override contextual evidence. Keep the raw
            # detector output intact and make this adjustment visible in fusion.
            if educational_context and sig.detector_name == "bert_classifier" and sig.is_malicious:
                val *= 0.10

            w = self.weights.get(sig.detector_name, 1.0)
            weighted_sum += val * w
            weight_total += w
            completed_values.append(val)
            contributions[sig.detector_name] = round(val * 100.0, 2)

            if sig.is_malicious and sig.attack_category and sig.attack_category != "BENIGN":
                if sig.attack_category not in detected_categories:
                    detected_categories.append(sig.attack_category)
                category_scores[sig.attack_category] = category_scores.get(sig.attack_category, 0.0) + val * w

        # Base weighted detector score (0..1)
        if weight_total > 0:
            base_detector_risk = weighted_sum / weight_total
        else:
            # All detectors unavailable -> never treat as safe; assign uncertain mid-risk floor
            base_detector_risk = 0.50

        # Peak-signal escalation: a single high-confidence critical detector cannot be drowned out by weak benign signals
        peak_detector_risk = max(completed_values) if completed_values else 0.50
        combined_detector_risk = 0.55 * base_detector_risk + 0.45 * peak_detector_risk

        # Detector disagreement (standard deviation across completed detectors)
        disagreement = 0.0
        if len(completed_values) >= 2:
            mean = sum(completed_values) / len(completed_values)
            variance = sum((v - mean) ** 2 for v in completed_values) / len(completed_values)
            disagreement = round(min(1.0, math.sqrt(variance) * 2.0), 4)

        # Provenance interaction: untrusted source + suspicious signal amplifies risk;
        # trusted system instructions with zero malicious signals remain low risk.
        prov_factor = provenance_risk * (0.35 if combined_detector_risk >= 0.30 or not is_trusted_source else 0.10)
        if not is_trusted_source and combined_detector_risk >= 0.45 and provenance_risk >= 0.50:
            prov_factor += 0.12

        # Multi-turn escalation & threat intelligence matches (TI only amplifies when at least one signal or high-risk provenance exists)
        has_malicious_signal = any(
            s.status == "completed"
            and s.is_malicious
            and not (educational_context and s.detector_name == "bert_classifier")
            for s in signals
        )
        mt_factor = multi_turn_boost * 0.45
        ti_factor = min(0.15, 0.08 * threat_match_count) if (has_malicious_signal or provenance_risk >= 0.45) else 0.0

        # Action sensitivity multiplier
        sensitivity_bonus = 0.08 if action_sensitivity == "high" and combined_detector_risk >= 0.25 else 0.0

        # Uncertainty penalty when AI layers are unavailable and risk > 0.25
        ai_unavailable = sum(1 for name in ("bert_classifier", "prompt_guard", "security_llm") if name in unavailable)
        uncertainty_penalty = 0.06 * ai_unavailable if combined_detector_risk >= 0.25 else 0.0

        fused_01 = min(
            1.0,
            max(
                0.0,
                combined_detector_risk * 0.72 + prov_factor + mt_factor + ti_factor + sensitivity_bonus + uncertainty_penalty,
            ),
        )
        # Preserve strong critical hits near 85-98
        if peak_detector_risk >= 0.85 and not is_trusted_source:
            fused_01 = max(fused_01, peak_detector_risk * 0.94)

        risk_score = round(fused_01 * 100.0, 2)
        risk_category = self._categorize_risk(risk_score)

        primary_category = "BENIGN"
        if category_scores and risk_score >= 30.0:
            primary_category = max(category_scores, key=lambda k: category_scores[k])

        contributions["provenance_risk"] = round(prov_factor * 100.0, 2)
        contributions["multi_turn_context"] = round(mt_factor * 100.0, 2)
        contributions["threat_intelligence"] = round(ti_factor * 100.0, 2)
        contributions["uncertainty_penalty"] = round(uncertainty_penalty * 100.0, 2)

        explanation = {
            "strategy": "adaptive_weighted_peak_provenance_fusion",
            "completed_detectors": [s.detector_name for s in signals if s.status == "completed"],
            "unavailable_or_skipped_detectors": unavailable,
            "base_detector_risk_pct": round(base_detector_risk * 100.0, 2),
            "peak_detector_risk_pct": round(peak_detector_risk * 100.0, 2),
            "detector_disagreement": disagreement,
            "action_sensitivity": action_sensitivity,
            "context_adjustments": ["educational_discussion_bert_dampening"] if educational_context else [],
            "thresholds": {
                "low_max": self.low_max,
                "medium_max": self.medium_max,
                "high_max": self.high_max,
                "note": "Initial configurable thresholds, not validated scientific thresholds.",
            },
            "contributions": contributions,
        }

        return RiskFusionResult(
            risk_score=risk_score,
            risk_category=risk_category,
            primary_attack_category=primary_category,
            detected_categories=detected_categories,
            detector_disagreement=disagreement,
            contributions=contributions,
            unavailable_detectors=unavailable,
            explanation=explanation,
        )
