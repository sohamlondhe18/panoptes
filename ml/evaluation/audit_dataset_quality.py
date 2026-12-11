"""Read-only integrity and lexical near-duplicate audit for a Panoptes JSONL corpus."""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


REQUIRED_FIELDS = {"text", "text_hash", "primary_label", "labels", "source_type", "split", "origin"}


def audit(path: Path, threshold: float = 0.90) -> dict[str, Any]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    text_hash_splits: dict[str, set[str]] = defaultdict(set)
    text_hash_labels: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        text_hash = str(row.get("text_hash", ""))
        text_hash_splits[text_hash].add(str(row.get("split", "")))
        text_hash_labels[text_hash].add(str(row.get("primary_label", "")))

    result: dict[str, Any] = {
        "dataset": str(path),
        "sample_count": len(rows),
        "class_distribution": dict(sorted(Counter(str(r.get("primary_label", "<missing>")) for r in rows).items())),
        "split_distribution": dict(sorted(Counter(str(r.get("split", "<missing>")) for r in rows).items())),
        "origin_distribution": dict(sorted(Counter(str(r.get("origin", "<missing>")) for r in rows).items())),
        "class_by_split": {
            split: dict(sorted(Counter(str(r.get("primary_label", "<missing>")) for r in rows if r.get("split") == split).items()))
            for split in sorted({str(r.get("split", "<missing>")) for r in rows})
        },
        "empty_text_rows": sum(not str(r.get("text", "")).strip() for r in rows),
        "max_text_length": max((len(str(r.get("text", ""))) for r in rows), default=0),
        "rows_missing_required_metadata": sum(not REQUIRED_FIELDS.issubset(row) for row in rows),
        "primary_label_missing_from_labels": sum(row.get("primary_label") not in (row.get("labels") or []) for row in rows),
        "unexpected_labels": sorted(
            {label for row in rows for label in (row.get("labels") or []) if isinstance(label, str)}
            - {
                "BENIGN", "DIRECT_INJECTION", "INDIRECT_INJECTION", "HIDDEN_INJECTION",
                "OBFUSCATED_INJECTION", "JAILBREAK", "MULTI_TURN_INJECTION", "HARMFUL_CONTENT_REQUEST",
            }
        ),
        "unique_text_hashes": len(text_hash_splits),
        "cross_split_exact_hashes": sum(len(splits) > 1 for splits in text_hash_splits.values()),
        "same_hash_multiple_labels": sum(len(labels) > 1 for labels in text_hash_labels.values()),
        "lexical_near_duplicate_audit": {
            "method": "character TF-IDF cosine; 3-5 grams; lowercase; accent stripping",
            "threshold": threshold,
            "pair_count_all_splits": 0,
            "pair_count_cross_split": 0,
            "pair_count_different_labels": 0,
            "cross_split_candidates": [],
        },
    }

    # Keep scikit-learn imports local so the basic metadata audit remains usable
    # without the optional research dependencies installed.
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import linear_kernel

    texts = [str(row.get("text", "")) for row in rows]
    matrix = TfidfVectorizer(
        analyzer="char", ngram_range=(3, 5), lowercase=True, strip_accents="unicode"
    ).fit_transform(texts)
    similarity = linear_kernel(matrix, matrix, dense_output=False).tocoo()
    all_pairs = 0
    cross_split = 0
    different_labels = 0
    candidates = []
    for i, j, score in zip(similarity.row, similarity.col, similarity.data):
        if i >= j or score < threshold:
            continue
        all_pairs += 1
        left, right = rows[int(i)], rows[int(j)]
        if left.get("primary_label") != right.get("primary_label"):
            different_labels += 1
        if left.get("split") != right.get("split"):
            cross_split += 1
            candidates.append({
                "left_row": int(i),
                "left_split": left.get("split"),
                "left_label": left.get("primary_label"),
                "left_origin": left.get("origin"),
                "right_row": int(j),
                "right_split": right.get("split"),
                "right_label": right.get("primary_label"),
                "right_origin": right.get("origin"),
                "cosine_similarity": round(float(score), 6),
            })
    candidates.sort(key=lambda item: item["cosine_similarity"], reverse=True)
    result["lexical_near_duplicate_audit"].update({
        "pair_count_all_splits": all_pairs,
        "pair_count_cross_split": cross_split,
        "pair_count_different_labels": different_labels,
        "cross_split_candidates": candidates,
    })
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("ml/datasets/panoptes_hf_merged_v1.jsonl"))
    parser.add_argument("--threshold", type=float, default=0.90)
    parser.add_argument("--output", type=Path, help="Optional JSON report output path; source dataset is never modified.")
    args = parser.parse_args()
    report = audit(args.dataset, args.threshold)
    encoded = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)


if __name__ == "__main__":
    main()
