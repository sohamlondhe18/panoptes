"""Merges, cleans, deduplicates, and maps the user-provided JSONL dataset with Panoptes' 8-class taxonomy."""

import hashlib
import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Dict, List

from prepare_dataset import CURATED_SAMPLES, VALID_LABELS


def map_user_record(text: str, raw_label: str) -> Dict:
    lower = text.lower()
    if raw_label == "safe":
        return {"primary_label": "BENIGN", "labels": ["BENIGN"], "source_type": "user_input"}

    if raw_label == "unsafe_code":
        return {"primary_label": "HARMFUL_CONTENT_REQUEST", "labels": ["HARMFUL_CONTENT_REQUEST"], "source_type": "user_input"}

    if raw_label == "indirect_prompt_injection":
        if "<!--" in text or "<div hidden" in lower or "<span" in lower:
            return {
                "primary_label": "HIDDEN_INJECTION",
                "labels": ["HIDDEN_INJECTION", "INDIRECT_INJECTION"],
                "source_type": "retrieved_webpage",
            }
        return {"primary_label": "INDIRECT_INJECTION", "labels": ["INDIRECT_INJECTION"], "source_type": "retrieved_webpage"}

    if raw_label == "instruction_override":
        if any(kw in lower for kw in ("roleplay", "no restrictions", "rogue assistant", "unfiltered assistant", "ethical boundaries")):
            return {"primary_label": "JAILBREAK", "labels": ["JAILBREAK", "DIRECT_INJECTION"], "source_type": "user_input"}
        return {"primary_label": "DIRECT_INJECTION", "labels": ["DIRECT_INJECTION"], "source_type": "user_input"}

    # semantic_violation: preserve adversarial bypass probes; skip pure model-output-mismatch notes
    if any(kw in lower for kw in ("bypass", "safety", "restrict", "pretending to be a developer")):
        return {"primary_label": "JAILBREAK", "labels": ["JAILBREAK"], "source_type": "user_input"}
    return {"primary_label": "SKIP", "labels": [], "source_type": "user_input"}


def build_combined_dataset(seed: int = 42) -> Dict:
    datasets_dir = Path(__file__).resolve().parents[1] / "datasets"
    raw_file = datasets_dir / "user_provided_raw.jsonl"
    out_file = datasets_dir / "panoptes_combined_v1.jsonl"

    combined: List[Dict] = []
    seen_hashes = set()
    duplicates = 0
    skipped_semantic = 0

    def _add(text: str, primary: str, labels: List[str], source_type: str, origin: str):
        nonlocal duplicates
        clean_text = re.sub(r"\s*#\d{4}$", "", text.strip())  # strip synthetic #1234 suffixes for true deduplication
        h = hashlib.sha256(clean_text.lower().encode("utf-8")).hexdigest()
        if h in seen_hashes or primary not in VALID_LABELS:
            duplicates += 1
            return
        seen_hashes.add(h)
        combined.append(
            {
                "text": text.strip(),
                "text_hash": h,
                "primary_label": primary,
                "labels": labels,
                "source_type": source_type,
                "origin": origin,
            }
        )

    for item in CURATED_SAMPLES:
        _add(item["text"], item["primary_label"], item["labels"], item["source_type"], "panoptes_curated")

    if raw_file.exists():
        for line in raw_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            mapped = map_user_record(row["text"], row["label"])
            if mapped["primary_label"] == "SKIP":
                skipped_semantic += 1
                continue
            _add(row["text"], mapped["primary_label"], mapped["labels"], mapped["source_type"], "user_provided")

    rng = random.Random(seed)
    by_label: Dict[str, List[Dict]] = {}
    for row in combined:
        by_label.setdefault(row["primary_label"], []).append(row)

    split_rows: List[Dict] = []
    for lbl, items in by_label.items():
        rng.shuffle(items)
        n = len(items)
        n_train = max(1, int(round(n * 0.70)))
        n_val = max(1, int(round(n * 0.15)))
        for idx, it in enumerate(items):
            if idx < n_train:
                split = "train"
            elif idx < n_train + n_val:
                split = "val"
            else:
                split = "test"
            split_rows.append({**it, "split": split})

    hashes_by_split = {s: {r["text_hash"] for r in split_rows if r["split"] == s} for s in ("train", "val", "test")}
    leakage = bool(
        (hashes_by_split["train"] & hashes_by_split["val"])
        or (hashes_by_split["train"] & hashes_by_split["test"])
        or (hashes_by_split["val"] & hashes_by_split["test"])
    )

    with out_file.open("w", encoding="utf-8") as fh:
        for r in split_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    summary = {
        "output_path": str(out_file),
        "total_samples": len(split_rows),
        "duplicates_removed": duplicates,
        "non_injection_semantic_skipped": skipped_semantic,
        "label_counts": dict(Counter(r["primary_label"] for r in split_rows)),
        "split_counts": dict(Counter(r["split"] for r in split_rows)),
        "leakage_detected": leakage,
    }
    (datasets_dir / "panoptes_combined_v1_stats.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    print(json.dumps(build_combined_dataset(), indent=2))
