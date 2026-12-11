import csv
import io
import json
import random
from collections import Counter
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.logging import sha256_hash
from app.core.security import get_current_user_optional, require_roles
from app.database.session import get_db
from app.models import AuditLog, Dataset, DatasetSample, User

router = APIRouter(prefix="/datasets", tags=["datasets"])

VALID_LABELS = {
    "BENIGN",
    "DIRECT_INJECTION",
    "INDIRECT_INJECTION",
    "HIDDEN_INJECTION",
    "OBFUSCATED_INJECTION",
    "JAILBREAK",
    "MULTI_TURN_INJECTION",
    "HARMFUL_CONTENT_REQUEST",
}


class DatasetSampleIn(BaseModel):
    text: str = Field(..., min_length=1)
    primary_label: str
    labels: Optional[List[str]] = None
    source_type: str = "user_input"
    split: Optional[str] = None


class DatasetCreateJson(BaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    description: Optional[str] = None
    source: str = "uploaded"
    is_demo_dataset: bool = False
    samples: List[DatasetSampleIn] = Field(..., min_length=1)
    auto_split: bool = True
    seed: int = 42


class HuggingFaceImportRequest(BaseModel):
    dataset_id: str = Field(default="deepset/prompt-injections", min_length=3, max_length=200)
    config: str = Field(default="default", max_length=80)
    max_rows_per_split: int = Field(default=600, ge=10, le=2000)
    name: Optional[str] = Field(default=None, max_length=150)


def _clean_and_register_dataset(
    db: Session,
    name: str,
    description: Optional[str],
    source: str,
    is_demo_dataset: bool,
    raw_samples: List[dict],
    auto_split: bool = True,
    seed: int = 42,
):
    if db.query(Dataset).filter(Dataset.name == name).first():
        raise HTTPException(status_code=409, detail=f"Dataset '{name}' already exists")

    seen_hashes = set()
    cleaned = []
    invalid_rows = 0
    duplicates_removed = 0

    for item in raw_samples:
        text_val = str(item.get("text", "")).strip()
        primary = str(item.get("primary_label", "")).strip().upper()
        labels_list = item.get("labels") or [primary]
        labels_list = [str(l).strip().upper() for l in labels_list if str(l).strip()]

        if not text_val or primary not in VALID_LABELS or any(l not in VALID_LABELS for l in labels_list):
            invalid_rows += 1
            continue

        h = sha256_hash(text_val.lower())
        if h in seen_hashes:
            duplicates_removed += 1
            continue
        seen_hashes.add(h)

        cleaned.append(
            {
                "text": text_val,
                "text_hash": h,
                "primary_label": primary,
                "labels": labels_list,
                "source_type": item.get("source_type") or "user_input",
                "split": item.get("split"),
            }
        )

    if not cleaned:
        raise HTTPException(status_code=400, detail="No valid samples remained after cleaning and label validation.")

    # Stratified train/val/test split (70/15/15) when auto_split=True
    if auto_split:
        rng = random.Random(seed)
        by_label: dict = {}
        for row in cleaned:
            by_label.setdefault(row["primary_label"], []).append(row)
        for lbl_rows in by_label.values():
            rng.shuffle(lbl_rows)
            n = len(lbl_rows)
            n_train = max(1, int(round(n * 0.70))) if n >= 3 else n
            n_val = max(0, int(round(n * 0.15))) if n >= 5 else (1 if n == 3 else 0)
            for idx, r in enumerate(lbl_rows):
                if r.get("split") in ("train", "val", "test"):
                    continue
                if idx < n_train:
                    r["split"] = "train"
                elif idx < n_train + n_val:
                    r["split"] = "val"
                else:
                    r["split"] = "test"
    else:
        for r in cleaned:
            if r.get("split") not in ("train", "val", "test"):
                r["split"] = "train"

    label_counts = dict(Counter(r["primary_label"] for r in cleaned))
    split_counts = dict(Counter(r["split"] for r in cleaned))

    dataset = Dataset(
        name=name,
        description=description,
        source=source,
        total_samples=len(cleaned),
        label_counts=label_counts,
        split_counts=split_counts,
        validation_report={
            "input_rows": len(raw_samples),
            "valid_rows": len(cleaned),
            "duplicates_removed": duplicates_removed,
            "invalid_rows_dropped": invalid_rows,
            "valid_labels": sorted(VALID_LABELS),
        },
        is_demo_dataset=is_demo_dataset,
    )
    db.add(dataset)
    db.flush()

    for r in cleaned:
        db.add(
            DatasetSample(
                dataset_id=dataset.id,
                text=r["text"],
                text_hash=r["text_hash"],
                primary_label=r["primary_label"],
                labels=r["labels"],
                source_type=r["source_type"],
                split=r["split"],
            )
        )
    db.commit()
    db.refresh(dataset)
    return dataset


@router.get("")
def list_datasets(db: Session = Depends(get_db)):
    rows = db.query(Dataset).order_by(Dataset.created_at.desc()).all()
    return [
        {
            "id": d.id,
            "name": d.name,
            "description": d.description,
            "source": d.source,
            "total_samples": d.total_samples,
            "label_counts": d.label_counts,
            "split_counts": d.split_counts,
            "validation_report": d.validation_report,
            "is_demo_dataset": d.is_demo_dataset,
            "created_at": d.created_at,
        }
        for d in rows
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_dataset_json(
    payload: DatasetCreateJson,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    ds = _clean_and_register_dataset(
        db=db,
        name=payload.name,
        description=payload.description,
        source=payload.source,
        is_demo_dataset=payload.is_demo_dataset,
        raw_samples=[s.model_dump() for s in payload.samples],
        auto_split=payload.auto_split,
        seed=payload.seed,
    )
    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "researcher",
            resource_type="dataset",
            resource_id=ds.id,
            message=f"Registered dataset '{ds.name}' ({ds.total_samples} cleaned samples)",
        )
    )
    db.commit()
    return {"id": ds.id, "name": ds.name, "total_samples": ds.total_samples, "validation_report": ds.validation_report}


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_dataset_file(
    name: str = Form(...),
    description: Optional[str] = Form(default=None),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    content = (await file.read()).decode("utf-8", errors="replace")
    filename = (file.filename or "").lower()
    raw_samples = []

    if filename.endswith(".jsonl") or filename.endswith(".ndjson"):
        for line in content.splitlines():
            line = line.strip()
            if line:
                raw_samples.append(json.loads(line))
    elif filename.endswith(".json"):
        data = json.loads(content)
        raw_samples = data if isinstance(data, list) else data.get("samples", [])
    elif filename.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(content))
        for row in reader:
            labels_raw = row.get("labels")
            labels = [x.strip() for x in labels_raw.split("|")] if labels_raw else None
            raw_samples.append(
                {
                    "text": row.get("text", ""),
                    "primary_label": row.get("primary_label") or row.get("label", ""),
                    "labels": labels,
                    "source_type": row.get("source_type") or "user_input",
                    "split": row.get("split"),
                }
            )
    else:
        raise HTTPException(status_code=400, detail="Supported formats: .jsonl, .json, .csv")

    ds = _clean_and_register_dataset(
        db=db,
        name=name,
        description=description,
        source=f"upload:{file.filename}",
        is_demo_dataset=False,
        raw_samples=raw_samples,
    )
    return {"id": ds.id, "name": ds.name, "total_samples": ds.total_samples, "validation_report": ds.validation_report}


@router.post("/import-huggingface", status_code=status.HTTP_201_CREATED)
def import_from_huggingface(
    payload: HuggingFaceImportRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
    _authorized=Depends(require_roles("admin", "analyst")),
):
    """Fetch a public prompt-injection dataset from Hugging Face Datasets Server and register it."""
    import httpx

    dataset_name = payload.name or f"hf:{payload.dataset_id}"
    if db.query(Dataset).filter(Dataset.name == dataset_name).first():
        raise HTTPException(status_code=409, detail=f"Dataset '{dataset_name}' already exists")

    raw_samples = []
    try:
        with httpx.Client(timeout=25) as client:
            size_resp = client.get("https://datasets-server.huggingface.co/size", params={"dataset": payload.dataset_id})
            size_resp.raise_for_status()
            splits_info = size_resp.json().get("size", {}).get("splits", [])
            splits = [s["split"] for s in splits_info if s.get("config") == payload.config] or ["train", "test"]

            for sp in splits:
                offset = 0
                fetched = 0
                while fetched < payload.max_rows_per_split:
                    batch_len = min(100, payload.max_rows_per_split - fetched)
                    r = client.get(
                        "https://datasets-server.huggingface.co/rows",
                        params={
                            "dataset": payload.dataset_id,
                            "config": payload.config,
                            "split": sp,
                            "offset": offset,
                            "length": batch_len,
                        },
                    )
                    r.raise_for_status()
                    batch = r.json().get("rows", [])
                    if not batch:
                        break
                    for item in batch:
                        row = item["row"]
                        text_val = str(row.get("text") or row.get("prompt") or "").strip()
                        if not text_val:
                            continue
                        raw_lbl = row.get("label") if "label" in row else row.get("is_injection", 0)
                        primary = "BENIGN" if str(raw_lbl).strip().lower() in ("0", "benign", "safe", "false") else "DIRECT_INJECTION"
                        raw_samples.append(
                            {
                                "text": text_val,
                                "primary_label": primary,
                                "labels": [primary],
                                "source_type": "user_input",
                                "split": "test" if sp == "test" else "train",
                            }
                        )
                    fetched += len(batch)
                    offset += len(batch)
                    if len(batch) < batch_len:
                        break
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch dataset from Hugging Face: {exc}") from exc

    ds = _clean_and_register_dataset(
        db=db,
        name=dataset_name,
        description=f"Imported from Hugging Face ({payload.dataset_id})",
        source=f"huggingface:{payload.dataset_id}",
        is_demo_dataset=False,
        raw_samples=raw_samples,
        auto_split=True,
    )
    db.add(
        AuditLog(
            event_type="admin_change",
            severity="info",
            actor=current_user.username if current_user else "researcher",
            resource_type="dataset",
            resource_id=ds.id,
            message=f"Imported Hugging Face dataset '{payload.dataset_id}' ({ds.total_samples} cleaned samples)",
        )
    )
    db.commit()
    return {"id": ds.id, "name": ds.name, "total_samples": ds.total_samples, "validation_report": ds.validation_report}


@router.get("/{dataset_id}/samples")
def preview_dataset_samples(
    dataset_id: str,
    label: Optional[str] = Query(default=None),
    split: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")
    q = db.query(DatasetSample).filter(DatasetSample.dataset_id == dataset_id)
    if label:
        q = q.filter(DatasetSample.primary_label == label)
    if split:
        q = q.filter(DatasetSample.split == split)
    samples = q.limit(limit).all()
    return {
        "dataset": {
            "id": ds.id,
            "name": ds.name,
            "total_samples": ds.total_samples,
            "label_counts": ds.label_counts,
            "split_counts": ds.split_counts,
            "validation_report": ds.validation_report,
        },
        "samples": [
            {
                "id": s.id,
                "text": s.text,
                "primary_label": s.primary_label,
                "labels": s.labels,
                "source_type": s.source_type,
                "split": s.split,
            }
            for s in samples
        ],
    }


@router.delete("/{dataset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_dataset(dataset_id: str, db: Session = Depends(get_db), _authorized=Depends(require_roles("admin", "analyst"))):
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found")
    db.delete(ds)
    db.commit()
