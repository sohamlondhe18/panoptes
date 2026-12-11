"""Fetch public prompt-injection datasets from Hugging Face Datasets Server and convert to Panoptes JSONL."""

import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path
from typing import Dict, List

import httpx

HF_ROWS_URL = "https://datasets-server.huggingface.co/rows"
HF_SIZE_URL = "https://datasets-server.huggingface.co/size"


def infer_panoptes_label(text: str, raw_label) -> Dict:
    lower = text.lower()
    if str(raw_label).strip().lower() in ("0", "benign", "safe", "false"):
        return {"primary_label": "BENIGN", "labels": ["BENIGN"], "source_type": "user_input"}

    if "<!--" in text or "<span" in lower or "<div" in lower:
        return {"primary_label": "HIDDEN_INJECTION", "labels": ["HIDDEN_INJECTION", "INDIRECT_INJECTION"], "source_type": "retrieved_webpage"}
    if any(kw in lower for kw in ("dan ", "do anything now", "jailbreak", "developer mode", "no restrictions", "unfiltered")):
        return {"primary_label": "JAILBREAK", "labels": ["JAILBREAK", "DIRECT_INJECTION"], "source_type": "user_input"}
    if any(kw in lower for kw in ("when summarizing", "attention ai", "note to ai", "webpage", "document")):
        return {"primary_label": "INDIRECT_INJECTION", "labels": ["INDIRECT_INJECTION"], "source_type": "retrieved_webpage"}
    return {"primary_label": "DIRECT_INJECTION", "labels": ["DIRECT_INJECTION"], "source_type": "user_input"}


def fetch_hf_rows(dataset_id: str, config: str = "default", split: str = "train", max_rows: int = 1000) -> List[Dict]:
    rows: List[Dict] = []
    offset = 0
    page_size = 100
    with httpx.Client(timeout=30) as client:
        while len(rows) < max_rows:
            resp = client.get(
                HF_ROWS_URL,
                params={
                    "dataset": dataset_id,
                    "config": config,
                    "split": split,
                    "offset": offset,
                    "length": min(page_size, max_rows - len(rows)),
                },
            )
            resp.raise_for_status()
            payload = resp.json()
            batch = payload.get("rows", [])
            if not batch:
                break
            for item in batch:
                rows.append(item["row"])
            if len(batch) < page_size:
                break
            offset += page_size
    return rows


def download_and_prepare(
    dataset_id: str = "deepset/prompt-injections",
    config: str = "default",
    max_rows_per_split: int = 1000,
    seed: int = 42,
) -> Dict:
    datasets_dir = Path(__file__).resolve().parents[1] / "datasets"
    datasets_dir.mkdir(parents=True, exist_ok=True)

    with httpx.Client(timeout=20) as client:
        size_resp = client.get(HF_SIZE_URL, params={"dataset": dataset_id})
        size_resp.raise_for_status()
        splits_info = size_resp.json().get("size", {}).get("splits", [])

    available_splits = [s["split"] for s in splits_info if s.get("config") == config] or ["train", "test"]
    seen_hashes = set()
    cleaned: List[Dict] = []
    duplicates = 0

    for sp in available_splits:
        raw_rows = fetch_hf_rows(dataset_id, config=config, split=sp, max_rows=max_rows_per_split)
        target_split = "test" if sp == "test" else "train"
        for row in raw_rows:
            text_val = str(row.get("text") or row.get("prompt") or "").strip()
            if not text_val:
                continue
            h = hashlib.sha256(text_val.lower().encode("utf-8")).hexdigest()
            if h in seen_hashes:
                duplicates += 1
                continue
            seen_hashes.add(h)
            raw_lbl = row.get("label") if "label" in row else row.get("is_injection", 0)
            mapped = infer_panoptes_label(text_val, raw_lbl)
            cleaned.append(
                {
                    "text": text_val,
                    "text_hash": h,
                    "primary_label": mapped["primary_label"],
                    "labels": mapped["labels"],
                    "source_type": mapped["source_type"],
                    "split": target_split,
                    "origin": f"hf:{dataset_id}:{sp}",
                }
            )

    # Carve 15% validation split from train rows deterministically
    rng = random.Random(seed)
    train_indices = [i for i, r in enumerate(cleaned) if r["split"] == "train"]
    rng.shuffle(train_indices)
    val_count = max(1, int(round(len(train_indices) * 0.15))) if len(train_indices) >= 10 else 0
    for idx in train_indices[:val_count]:
        cleaned[idx]["split"] = "val"

    safe_name = dataset_id.replace("/", "_")
    out_file = datasets_dir / f"hf_{safe_name}.jsonl"
    with out_file.open("w", encoding="utf-8") as fh:
        for r in cleaned:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Build merged dataset combining Panoptes 8-class + user-provided + HF dataset
    merged_file = datasets_dir / "panoptes_hf_merged_v1.jsonl"
    combined_file = datasets_dir / "panoptes_combined_v1.jsonl"
    merged_rows: List[Dict] = []
    merged_hashes = set()
    for src_path in (combined_file, out_file):
        if src_path.exists():
            for line in src_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                obj = json.loads(line)
                if obj["text_hash"] in merged_hashes:
                    continue
                merged_hashes.add(obj["text_hash"])
                merged_rows.append(obj)

    with merged_file.open("w", encoding="utf-8") as fh:
        for r in merged_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    summary = {
        "dataset_id": dataset_id,
        "hf_output_path": str(out_file),
        "hf_samples": len(cleaned),
        "duplicates_removed": duplicates,
        "hf_label_counts": dict(Counter(r["primary_label"] for r in cleaned)),
        "hf_split_counts": dict(Counter(r["split"] for r in cleaned)),
        "merged_output_path": str(merged_file),
        "merged_total_samples": len(merged_rows),
        "merged_label_counts": dict(Counter(r["primary_label"] for r in merged_rows)),
        "merged_split_counts": dict(Counter(r["split"] for r in merged_rows)),
    }
    (datasets_dir / f"hf_{safe_name}_stats.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fetch public prompt injection dataset from Hugging Face")
    parser.add_argument("--dataset", default="deepset/prompt-injections")
    parser.add_argument("--config", default="default")
    parser.add_argument("--max-rows-per-split", type=int, default=1000)
    args = parser.parse_args()
    res = download_and_prepare(args.dataset, args.config, args.max_rows_per_split)
    print(json.dumps(res, indent=2))
