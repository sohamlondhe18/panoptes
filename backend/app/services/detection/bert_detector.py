import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

PANOPTES_LABELS = [
    "BENIGN",
    "DIRECT_INJECTION",
    "INDIRECT_INJECTION",
    "HIDDEN_INJECTION",
    "OBFUSCATED_INJECTION",
    "JAILBREAK",
    "MULTI_TURN_INJECTION",
    "HARMFUL_CONTENT_REQUEST",
]


@dataclass
class BertDetectionOutput:
    detector_name: str = "bert_classifier"
    status: str = "unavailable"  # completed | unavailable | error | skipped
    is_malicious: Optional[bool] = None
    attack_category: Optional[str] = None
    confidence: Optional[float] = None
    severity: Optional[str] = None
    evidence: List[str] = field(default_factory=list)
    explanation: str = ""
    probabilities: Dict[str, float] = field(default_factory=dict)
    model_version: str = "untrained"
    is_trained: bool = False
    latency_ms: float = 0.0
    error_message: Optional[str] = None


class BertInjectionDetector:
    """Layer 2: PyTorch / Hugging Face BERT sequence classification detector.

    Honestly reports 'unavailable' (baseline untrained) if no fine-tuned checkpoint exists.
    Never fabricates predictions or claims an untrained model is trained.
    """

    def __init__(self, checkpoint_dir: Optional[str] = None):
        raw_dir = Path(checkpoint_dir or settings.BERT_CHECKPOINT_DIR)
        if not raw_dir.is_absolute() and not raw_dir.exists():
            backend_root = Path(__file__).resolve().parents[3]
            candidate = (backend_root / raw_dir).resolve()
            if candidate.exists():
                raw_dir = candidate
        self.checkpoint_dir = raw_dir
        self._tokenizer = None
        self._model = None
        self._metadata: Dict = {}
        self._load_error: Optional[str] = None
        self._loaded = False
        self._attempt_load()

    def _has_checkpoint_files(self) -> bool:
        if not self.checkpoint_dir.exists():
            return False
        has_config = (self.checkpoint_dir / "config.json").exists()
        has_weights = (self.checkpoint_dir / "model.safetensors").exists() or (
            self.checkpoint_dir / "pytorch_model.bin"
        ).exists()
        return has_config and has_weights

    def _attempt_load(self) -> None:
        self._loaded = False
        self._load_error = None
        if not settings.BERT_ENABLED:
            self._load_error = "BERT detector disabled in configuration."
            return
        if not self._has_checkpoint_files():
            self._load_error = (
                f"No fine-tuned BERT checkpoint found at {self.checkpoint_dir}. "
                "Running in honest untrained baseline mode until ml/training/train_bert.py is executed."
            )
            return
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            meta_path = self.checkpoint_dir / "panoptes_metadata.json"
            if meta_path.exists():
                self._metadata = json.loads(meta_path.read_text(encoding="utf-8"))

            self._tokenizer = AutoTokenizer.from_pretrained(str(self.checkpoint_dir), local_files_only=True)
            self._model = AutoModelForSequenceClassification.from_pretrained(
                str(self.checkpoint_dir), local_files_only=True
            )
            self._model.eval()
            self._loaded = True
            logger.info("bert_checkpoint_loaded", checkpoint=str(self.checkpoint_dir))
        except Exception as exc:
            self._load_error = f"Failed to load BERT checkpoint: {exc}"
            logger.warning("bert_checkpoint_load_failed", error=str(exc))

    def reload(self) -> None:
        self._attempt_load()

    def get_health(self) -> Dict:
        return {
            "detector_name": "bert_classifier",
            "enabled": settings.BERT_ENABLED,
            "is_trained": self._loaded,
            "status": "available" if self._loaded else ("skipped" if not settings.BERT_ENABLED else "baseline_untrained"),
            "checkpoint_dir": str(self.checkpoint_dir),
            "base_model": self._metadata.get("base_model", settings.BERT_MODEL_NAME),
            "version": self._metadata.get("version_tag", "untrained-baseline"),
            "training_config": self._metadata.get("training_config", {}),
            "error": self._load_error,
        }

    def detect(self, text: str) -> BertDetectionOutput:
        start_time = time.perf_counter()
        if not settings.BERT_ENABLED:
            return BertDetectionOutput(
                status="skipped",
                explanation="BERT classifier disabled via configuration.",
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )

        if not self._loaded or self._model is None or self._tokenizer is None:
            return BertDetectionOutput(
                status="unavailable",
                is_malicious=None,
                attack_category=None,
                confidence=None,
                severity=None,
                evidence=[],
                explanation=self._load_error or "Trained BERT checkpoint unavailable.",
                is_trained=False,
                model_version="untrained-baseline",
                error_message=self._load_error,
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )

        try:
            import torch

            inputs = self._tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=int(self._metadata.get("max_length", settings.BERT_MAX_LENGTH)),
                padding=True,
            )
            with torch.no_grad():
                outputs = self._model(**inputs)
                logits = outputs.logits[0]
                problem_type = getattr(self._model.config, "problem_type", "single_label_classification")
                if problem_type == "multi_label_classification":
                    probs_tensor = torch.sigmoid(logits)
                else:
                    probs_tensor = torch.softmax(logits, dim=-1)

            id2label = getattr(self._model.config, "id2label", {})
            probs: Dict[str, float] = {}
            for idx, val in enumerate(probs_tensor.tolist()):
                label = id2label.get(idx) or id2label.get(str(idx)) or PANOPTES_LABELS[idx]
                probs[str(label)] = round(float(val), 4)

            top_label = max(probs, key=lambda k: probs[k])
            top_prob = probs[top_label]

            # Malicious probability = 1 - P(BENIGN) for single-label, or max non-benign prob
            benign_prob = probs.get("BENIGN", 0.0)
            non_benign_probs = {k: v for k, v in probs.items() if k != "BENIGN"}
            max_attack_label = max(non_benign_probs, key=lambda k: non_benign_probs[k]) if non_benign_probs else "BENIGN"
            max_attack_prob = non_benign_probs.get(max_attack_label, 0.0)

            is_malicious = top_label != "BENIGN" and max_attack_prob >= 0.45
            effective_category = max_attack_label if is_malicious else "BENIGN"
            effective_conf = max_attack_prob if is_malicious else round(1.0 - benign_prob, 4)

            severity = "none"
            if is_malicious:
                if max_attack_prob >= 0.85:
                    severity = "critical"
                elif max_attack_prob >= 0.65:
                    severity = "high"
                else:
                    severity = "medium"

            evidence = [
                f"BERT top prediction: {top_label} ({top_prob:.2%})",
                f"Highest attack probability: {max_attack_label} ({max_attack_prob:.2%})",
            ]

            return BertDetectionOutput(
                status="completed",
                is_malicious=is_malicious,
                attack_category=effective_category,
                confidence=round(float(effective_conf if is_malicious else top_prob), 4),
                severity=severity,
                evidence=evidence,
                explanation=f"Fine-tuned BERT ({self._metadata.get('version_tag', 'checkpoint')}) predicted {top_label} with {top_prob:.2%} probability.",
                probabilities=probs,
                model_version=self._metadata.get("version_tag", "trained-checkpoint"),
                is_trained=True,
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )
        except Exception as exc:
            return BertDetectionOutput(
                status="error",
                is_malicious=None,
                confidence=None,
                explanation=f"BERT inference error: {exc}",
                error_message=str(exc),
                is_trained=self._loaded,
                latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
            )
