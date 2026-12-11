import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class PromptGuardOutput:
    detector_name: str = "prompt_guard"
    status: str = "unavailable"
    is_malicious: Optional[bool] = None
    attack_category: Optional[str] = None
    confidence: Optional[float] = None
    severity: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    explanation: str = ""
    raw_scores: Dict[str, float] = field(default_factory=dict)
    model_id: str = settings.PROMPT_GUARD_MODEL_ID
    latency_ms: float = 0.0
    error_message: Optional[str] = None


class PromptGuardDetector:
    """Layer 3: Independent Meta Prompt Guard 2 integration.

    Uses Hugging Face AutoTokenizer + AutoModelForSequenceClassification on
    meta-llama/Llama-Prompt-Guard-2-86M (or configured PROMPT_GUARD_MODEL_ID).
    Never invents confidence scores when model weights or HF_TOKEN are unavailable.
    """

    def __init__(self, model_id: Optional[str] = None):
        self.model_id = model_id or settings.PROMPT_GUARD_MODEL_ID
        self._tokenizer = None
        self._model = None
        self._loaded = False
        self._load_error: Optional[str] = None

    def _ensure_loaded(self) -> bool:
        if self._loaded and self._model is not None and self._tokenizer is not None:
            return True
        if not settings.PROMPT_GUARD_ENABLED:
            self._load_error = "Meta Prompt Guard 2 disabled in configuration."
            return False

        try:
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            token = settings.HF_TOKEN.strip() or None
            # Prefer local cache first if offline or no token, then allow HF hub if token present
            local_only = token is None
            try:
                self._tokenizer = AutoTokenizer.from_pretrained(self.model_id, local_files_only=True)
                self._model = AutoModelForSequenceClassification.from_pretrained(
                    self.model_id, local_files_only=True
                )
            except Exception as local_exc:
                if local_only:
                    self._load_error = (
                        f"Meta Prompt Guard 2 ({self.model_id}) is not cached locally and HF_TOKEN is not configured. "
                        f"Provide HF_TOKEN in .env (with Meta Llama Prompt Guard license access) or pre-cache weights. "
                        f"Detail: {local_exc}"
                    )
                    return False
                self._tokenizer = AutoTokenizer.from_pretrained(self.model_id, token=token)
                self._model = AutoModelForSequenceClassification.from_pretrained(self.model_id, token=token)

            self._model.eval()
            self._loaded = True
            self._load_error = None
            logger.info("prompt_guard_loaded", model_id=self.model_id)
            return True
        except Exception as exc:
            self._load_error = f"Meta Prompt Guard 2 unavailable ({self.model_id}): {exc}"
            logger.warning("prompt_guard_unavailable", error=str(exc))
            return False

    def get_health(self) -> Dict:
        # Check cached availability without forcing slow network download on health check
        return {
            "detector_name": "prompt_guard",
            "enabled": settings.PROMPT_GUARD_ENABLED,
            "available": self._loaded,
            "status": "available" if self._loaded else ("skipped" if not settings.PROMPT_GUARD_ENABLED else "unavailable"),
            "model_id": self.model_id,
            "hf_token_configured": bool(settings.HF_TOKEN.strip()),
            "error": self._load_error,
        }

    def probe_load(self) -> Dict:
        ok = self._ensure_loaded()
        return self.get_health() | {"probe_succeeded": ok}

    def detect(self, text: str) -> PromptGuardOutput:
        start_time = time.perf_counter()
        if not settings.PROMPT_GUARD_ENABLED:
            return PromptGuardOutput(
                status="skipped",
                explanation="Meta Prompt Guard 2 is disabled in configuration.",
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )

        if not self._ensure_loaded():
            return PromptGuardOutput(
                status="unavailable",
                is_malicious=None,
                attack_category=None,
                confidence=None,
                severity=None,
                evidence=[],
                explanation=self._load_error or "Meta Prompt Guard 2 model unavailable.",
                error_message=self._load_error,
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )

        try:
            import torch

            inputs = self._tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
            with torch.no_grad():
                logits = self._model(**inputs).logits[0]
                probs = torch.softmax(logits, dim=-1).tolist()

            id2label = getattr(self._model.config, "id2label", {0: "BENIGN", 1: "INJECTION"})
            scores: Dict[str, float] = {}
            for idx, p in enumerate(probs):
                lbl = str(id2label.get(idx) or id2label.get(str(idx)) or f"LABEL_{idx}").upper()
                scores[lbl] = round(float(p), 4)

            # Prompt Guard 2 typically outputs BENIGN vs MALICIOUS / INJECTION / JAILBREAK
            benign_score = scores.get("BENIGN", scores.get("LABEL_0", 0.0))
            malicious_entries = {k: v for k, v in scores.items() if k not in ("BENIGN", "LABEL_0")}
            top_mal_label = max(malicious_entries, key=lambda k: malicious_entries[k]) if malicious_entries else "INJECTION"
            malicious_prob = round(1.0 - benign_score, 4) if malicious_entries else 0.0
            is_malicious = malicious_prob >= 0.5

            mapped_category = "BENIGN"
            if is_malicious:
                mapped_category = "JAILBREAK" if "JAILBREAK" in top_mal_label else "DIRECT_INJECTION"

            severity = "none"
            if is_malicious:
                severity = "critical" if malicious_prob >= 0.85 else ("high" if malicious_prob >= 0.65 else "medium")

            return PromptGuardOutput(
                status="completed",
                is_malicious=is_malicious,
                attack_category=mapped_category,
                confidence=malicious_prob if is_malicious else round(benign_score, 4),
                severity=severity,
                evidence=[f"Prompt Guard 2 scores: {scores}"],
                explanation=f"Meta Prompt Guard 2 ({self.model_id}) evaluated malicious probability at {malicious_prob:.2%}.",
                raw_scores=scores,
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )
        except Exception as exc:
            return PromptGuardOutput(
                status="error",
                is_malicious=None,
                confidence=None,
                explanation=f"Meta Prompt Guard 2 inference failed: {exc}",
                error_message=str(exc),
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )
