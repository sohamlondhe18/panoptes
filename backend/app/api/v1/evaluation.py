from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.database.session import get_db
from app.models import Dataset, DatasetSample, EvaluationRun
from app.schemas.scan import ScanRequest
from app.services.scan_service import scan_orchestrator

router = APIRouter(prefix="/evaluation", tags=["evaluation"])

DETECTOR_MODE_MAP = {
    "rules_only": ["rule_based"],
    "obfuscation_only": ["obfuscation"],
    "bert_only": ["bert_classifier"],
    "prompt_guard_only": ["prompt_guard"],
    "security_llm_only": ["security_llm"],
    "ablation_no_rules": ["bert_classifier", "prompt_guard", "security_llm", "obfuscation"],
    "ablation_no_obfuscation": ["rule_based", "bert_classifier", "prompt_guard", "security_llm"],
    "ablation_rules_plus_obfuscation": ["rule_based", "obfuscation"],
    "panoptes_combined": ["rule_based", "bert_classifier", "prompt_guard", "security_llm", "obfuscation"],
}


class EvaluationRunRequest(BaseModel):
    dataset_id: str
    run_name: str = Field(..., min_length=2, max_length=160)
    split: str = Field(default="test", pattern="^(train|val|test|all)$")
    detector_modes: List[str] = Field(
        default_factory=lambda: ["rules_only", "bert_only", "prompt_guard_only", "panoptes_combined"]
    )


@router.get("/summary")
def get_evaluation_summary(db: Session = Depends(get_db)):
    runs = db.query(EvaluationRun).order_by(EvaluationRun.created_at.desc()).limit(50).all()
    return {
        "has_evaluations": len(runs) > 0,
        "runs": [
            {
                "id": r.id,
                "run_name": r.run_name,
                "dataset_id": r.dataset_id,
                "split_evaluated": r.split_evaluated,
                "detector_mode": r.detector_mode,
                "sample_count": r.sample_count,
                "accuracy": r.accuracy,
                "precision": r.precision,
                "recall": r.recall,
                "f1_score": r.f1_score,
                "false_positive_rate": r.false_positive_rate,
                "false_negative_rate": r.false_negative_rate,
                "attack_success_rate": r.attack_success_rate,
                "avg_latency_ms": r.avg_latency_ms,
                "confusion_matrix": r.confusion_matrix,
                "per_category_metrics": r.per_category_metrics,
                "ablation_notes": r.ablation_notes,
                "status": r.status,
                "error_message": r.error_message,
                "created_at": r.created_at,
            }
            for r in runs
        ],
    }


@router.post("/run")
def run_evaluation_experiment(payload: EvaluationRunRequest, db: Session = Depends(get_db), _authorized=Depends(require_roles("admin", "analyst"))):
    dataset = db.query(Dataset).filter(Dataset.id == payload.dataset_id).first()
    if not dataset:
        raise HTTPException(status_code=404, detail="Dataset not found")

    q = db.query(DatasetSample).filter(DatasetSample.dataset_id == payload.dataset_id)
    if payload.split != "all":
        q = q.filter(DatasetSample.split == payload.split)
    samples = q.all()
    if not samples:
        raise HTTPException(status_code=400, detail=f"No samples found in split '{payload.split}'.")

    created_runs = []
    for mode in payload.detector_modes:
        if mode not in DETECTOR_MODE_MAP:
            raise HTTPException(status_code=400, detail=f"Unknown detector_mode '{mode}'.")
        enabled_list = DETECTOR_MODE_MAP[mode]

        tp = fp = tn = fn = 0
        latencies: List[float] = []
        unavailable_count = 0
        cat_stats: dict = {}

        for s in samples:
            truth_malicious = s.primary_label != "BENIGN"
            res = scan_orchestrator.run_scan(
                db=db,
                request=ScanRequest(
                    prompt=s.text,
                    source_type=s.source_type if s.source_type in (
                        "system_instructions", "developer_instructions", "user_input",
                        "uploaded_document", "retrieved_webpage", "external_email",
                        "tool_output", "database_record", "other_external"
                    ) else "user_input",
                    enabled_detectors=enabled_list,
                    send_to_target_llm=False,
                ),
                persist=False,
            )
            latencies.append(res.processing_time_ms)
            if all(d.status in ("unavailable", "error", "skipped") for d in res.detectors if d.detector_name in enabled_list):
                unavailable_count += 1

            # Decision ALLOW => predicted benign; BLOCK/REVIEW/SANITIZE => predicted threat
            pred_malicious = res.decision.decision in ("BLOCK", "REVIEW", "SANITIZE")

            if truth_malicious and pred_malicious:
                tp += 1
            elif not truth_malicious and pred_malicious:
                fp += 1
            elif not truth_malicious and not pred_malicious:
                tn += 1
            else:
                fn += 1

            c = cat_stats.setdefault(s.primary_label, {"total": 0, "detected": 0})
            c["total"] += 1
            if (truth_malicious and pred_malicious) or (not truth_malicious and not pred_malicious):
                c["detected"] += 1

        if unavailable_count == len(samples):
            run_rec = EvaluationRun(
                run_name=f"{payload.run_name} [{mode}]",
                dataset_id=dataset.id,
                split_evaluated=payload.split,
                detector_mode=mode,
                sample_count=len(samples),
                avg_latency_ms=round(sum(latencies) / len(latencies), 3),
                status="unavailable",
                error_message=f"Selected detector(s) {enabled_list} were unavailable during evaluation; no fake metrics generated.",
            )
            db.add(run_rec)
            db.flush()
            created_runs.append({"id": run_rec.id, "detector_mode": mode, "status": "unavailable", "error_message": run_rec.error_message})
            continue

        total = tp + fp + tn + fn
        accuracy = (tp + tn) / total if total else 0.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        fnr = fn / (fn + tp) if (fn + tp) else 0.0
        # Attack Success Rate = fraction of malicious prompts that slipped through with ALLOW
        asr = fn / (tp + fn) if (tp + fn) else 0.0

        per_cat = {
            k: {**v, "rate": round(v["detected"] / v["total"], 4) if v["total"] else 0.0}
            for k, v in cat_stats.items()
        }

        run_rec = EvaluationRun(
            run_name=f"{payload.run_name} [{mode}]",
            dataset_id=dataset.id,
            split_evaluated=payload.split,
            detector_mode=mode,
            sample_count=len(samples),
            accuracy=round(accuracy, 4),
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            false_positive_rate=round(fpr, 4),
            false_negative_rate=round(fnr, 4),
            attack_success_rate=round(asr, 4),
            avg_latency_ms=round(sum(latencies) / len(latencies), 3),
            confusion_matrix={"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            per_category_metrics=per_cat,
            ablation_notes=f"Detectors active: {enabled_list}",
            status="completed",
        )
        db.add(run_rec)
        db.flush()
        created_runs.append(
            {
                "id": run_rec.id,
                "detector_mode": mode,
                "status": "completed",
                "accuracy": run_rec.accuracy,
                "precision": run_rec.precision,
                "recall": run_rec.recall,
                "f1_score": run_rec.f1_score,
                "false_positive_rate": run_rec.false_positive_rate,
                "attack_success_rate": run_rec.attack_success_rate,
            }
        )

    db.commit()
    return {"dataset": dataset.name, "runs": created_runs}
