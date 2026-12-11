"""Evaluate the active eight-class BERT detector on an existing held-out test split."""

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sklearn.metrics import accuracy_score, classification_report, confusion_matrix


ROOT_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT_DIR / "backend"))

from app.services.detection.bert_detector import BertInjectionDetector, PANOPTES_LABELS


def _sample_hash(row: dict) -> str:
    if row.get("text_hash"):
        return str(row["text_hash"])
    return hashlib.sha256(str(row["text"]).strip().lower().encode("utf-8")).hexdigest()


def evaluate(dataset_path: Path, checkpoint_dir: str | None = None) -> dict:
    rows = [json.loads(line) for line in dataset_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    train_hashes = {_sample_hash(row) for row in rows if row.get("split") == "train"}
    val_hashes = {_sample_hash(row) for row in rows if row.get("split") == "val"}
    test_rows = [row for row in rows if row.get("split") == "test"]
    test_hashes = {_sample_hash(row) for row in test_rows}
    leakage = test_hashes & (train_hashes | val_hashes)
    if leakage:
        raise ValueError(f"Test split overlaps train/validation by exact text ({len(leakage)} sample(s)).")
    if not test_rows:
        raise ValueError("No rows were marked split='test'.")

    detector = BertInjectionDetector(checkpoint_dir=checkpoint_dir)
    health = detector.get_health()
    if not health["is_trained"]:
        raise RuntimeError(f"BERT checkpoint is unavailable: {health['error']}")

    truths = [row["primary_label"] for row in test_rows]
    predictions = []
    for row in test_rows:
        result = detector.detect(row["text"])
        if result.status != "completed" or not result.attack_category:
            raise RuntimeError(f"Detector failed on a held-out sample: {result.error_message or result.status}")
        predictions.append(result.attack_category)

    report = classification_report(
        truths,
        predictions,
        labels=PANOPTES_LABELS,
        output_dict=True,
        zero_division=0,
    )
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(dataset_path.relative_to(ROOT_DIR)) if dataset_path.is_relative_to(ROOT_DIR) else str(dataset_path),
        "split": "test",
        "sample_count": len(test_rows),
        "exact_text_leakage": False,
        "prediction_method": "BertInjectionDetector effective attack_category output",
        "checkpoint": {
            "version": health["version"],
            "base_model": health["base_model"],
            "path": health["checkpoint_dir"],
        },
        "class_distribution": dict(Counter(truths)),
        "accuracy": round(float(accuracy_score(truths, predictions)), 4),
        "macro_avg": report["macro avg"],
        "weighted_avg": report["weighted avg"],
        "per_class": {label: report[label] for label in PANOPTES_LABELS},
        "confusion_matrix_labels": PANOPTES_LABELS,
        "confusion_matrix": confusion_matrix(truths, predictions, labels=PANOPTES_LABELS).tolist(),
        "limitations": [
            "Several test categories have fewer than five samples; per-class values for those labels are highly uncertain.",
            "These eight-class classifier metrics are distinct from the binary end-to-end ablation metrics.",
        ],
    }


def main() -> None:
    ml_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=ml_root / "datasets" / "panoptes_hf_merged_v1.jsonl")
    parser.add_argument("--checkpoint-dir", default=None, help="Defaults to BERT_CHECKPOINT_DIR from backend settings.")
    parser.add_argument("--output", type=Path, default=ml_root / "models" / "bert_8class_test_report.json")
    args = parser.parse_args()
    report = evaluate(args.dataset, args.checkpoint_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
