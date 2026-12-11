"""End-to-end evaluation & ablation script registering dataset + running real benchmarks in Panoptes DB."""

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app.api.v1.datasets import _clean_and_register_dataset
from app.api.v1.evaluation import EvaluationRunRequest, run_evaluation_experiment
from app.database.init_db import init_db
from app.database.session import SessionLocal
from app.models import Dataset, ModelVersion
from app.services.scan_service import scan_orchestrator


def main():
    hf_merged = ROOT_DIR / "ml" / "datasets" / "panoptes_hf_merged_v1.jsonl"
    combined_file = ROOT_DIR / "ml" / "datasets" / "panoptes_combined_v1.jsonl"
    if hf_merged.exists():
        dataset_file = hf_merged
        dataset_name = "panoptes_hf_merged_v1"
    elif combined_file.exists():
        dataset_file = combined_file
        dataset_name = "panoptes_combined_v1"
    else:
        dataset_file = ROOT_DIR / "ml" / "datasets" / "panoptes_research_v1.jsonl"
        dataset_name = "panoptes_research_v1"
    if not dataset_file.exists():
        raise FileNotFoundError(f"Dataset not found at {dataset_file}. Run ml/preprocessing/prepare_dataset.py first.")

    rows = [json.loads(line) for line in dataset_file.read_text(encoding="utf-8").splitlines() if line.strip()]

    db = SessionLocal()
    try:
        init_db(db)
        scan_orchestrator.bert_detector.reload()
        bert_health = scan_orchestrator.bert_detector.get_health()
        if bert_health["is_trained"]:
            mv = db.query(ModelVersion).filter(ModelVersion.model_family == "bert").first()
            if mv:
                mv.version_tag = bert_health["version"]
                mv.is_trained = True
                mv.training_config = bert_health.get("training_config", {})
                mv.notes = f"Trained checkpoint loaded from {bert_health['checkpoint_dir']}"
                db.commit()

        ds = db.query(Dataset).filter(Dataset.name == dataset_name).first()
        if not ds:
            ds = _clean_and_register_dataset(
                db=db,
                name=dataset_name,
                description="Cleaned & deduplicated 8-category Panoptes prompt injection & safety benchmark dataset.",
                source=f"ml/datasets/{dataset_file.name}",
                is_demo_dataset=True,
                raw_samples=rows,
                auto_split=False,
            )

        res = run_evaluation_experiment(
            EvaluationRunRequest(
                dataset_id=ds.id,
                run_name="Panoptes Phase 7 Ablation",
                split="test",
                detector_modes=[
                    "rules_only",
                    "obfuscation_only",
                    "bert_only",
                    "prompt_guard_only",
                    "security_llm_only",
                    "ablation_rules_plus_obfuscation",
                    "panoptes_combined",
                ],
            ),
            db=db,
        )

        report_path = ROOT_DIR / "ml" / "models" / "benchmark_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(json.dumps(res, indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
