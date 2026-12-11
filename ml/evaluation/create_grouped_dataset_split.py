"""Create a deterministic local-only grouped split without changing source rows."""

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel
from sklearn.model_selection import StratifiedGroupKFold


LABELS = [
    "BENIGN", "DIRECT_INJECTION", "INDIRECT_INJECTION", "HIDDEN_INJECTION",
    "OBFUSCATED_INJECTION", "JAILBREAK", "MULTI_TURN_INJECTION",
    "HARMFUL_CONTENT_REQUEST",
]


def create_split(source: Path, output_dir: Path, threshold: float = 0.90, seed: int = 2026) -> dict[str, Any]:
    rows = [json.loads(line) for line in source.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise ValueError("Dataset is empty.")
    unexpected = sorted({str(row.get("primary_label")) for row in rows} - set(LABELS))
    missing = sorted(set(LABELS) - {str(row.get("primary_label")) for row in rows})
    if unexpected or missing:
        raise ValueError(f"Expected exactly the eight Panoptes labels; missing={missing}, unexpected={unexpected}.")

    parent = list(range(len(rows)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    exact_owner: dict[str, int] = {}
    for index, row in enumerate(rows):
        normalized = " ".join(str(row.get("text", "")).casefold().split())
        # Derive the key from text itself; do not assume upstream hashes are correct.
        key = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        if key in exact_owner:
            union(index, exact_owner[key])
        else:
            exact_owner[key] = index

    texts = [str(row.get("text", "")) for row in rows]
    matrix = TfidfVectorizer(
        analyzer="char", ngram_range=(3, 5), lowercase=True, strip_accents="unicode"
    ).fit_transform(texts)
    similarities = linear_kernel(matrix, matrix, dense_output=False).tocoo()
    near_pairs = 0
    for left, right, score in zip(similarities.row, similarities.col, similarities.data):
        if left < right and score >= threshold:
            union(int(left), int(right))
            near_pairs += 1

    roots = [find(index) for index in range(len(rows))]
    root_to_id = {root: f"group-{number:04d}" for number, root in enumerate(sorted(set(roots)), 1)}
    group_ids = [root_to_id[root] for root in roots]
    labels = [str(row["primary_label"]) for row in rows]

    # Six stratified folds give four train folds and one each for validation/test.
    # Each of the eight labels has at least six distinct groups in this corpus.
    splitter = StratifiedGroupKFold(n_splits=6, shuffle=True, random_state=seed)
    fold_for_row: list[int | None] = [None] * len(rows)
    for fold, (_, held_out) in enumerate(splitter.split([[0]] * len(rows), labels, group_ids)):
        for index in held_out:
            fold_for_row[int(index)] = fold
    if any(fold is None for fold in fold_for_row):
        raise RuntimeError("Grouped splitter failed to assign every row.")

    # Fold zero is the test set and fold one is validation; both are fixed by the seed.
    split_for_row = ["test" if fold == 0 else "val" if fold == 1 else "train" for fold in fold_for_row]
    split_groups: dict[str, set[str]] = defaultdict(set)
    for group_id, split in zip(group_ids, split_for_row):
        split_groups[split].add(group_id)
    if any(split_groups[left] & split_groups[right] for left, right in (("train", "val"), ("train", "test"), ("val", "test"))):
        raise RuntimeError("Group leakage detected across generated splits.")

    output_dir.mkdir(parents=True, exist_ok=True)
    partition_rows: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "test": []}
    for row, group_id, split in zip(rows, group_ids, split_for_row):
        derived = dict(row)
        derived["original_split"] = row.get("split")
        derived["split"] = split
        derived["leakage_group_id"] = group_id
        partition_rows[split].append(derived)
    for split, partition in partition_rows.items():
        (output_dir / f"{split}.jsonl").write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in partition), encoding="utf-8"
        )
    combined = [row for split in ("train", "val", "test") for row in partition_rows[split]]
    (output_dir / "grouped_dataset.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in combined), encoding="utf-8"
    )

    return {
        "source": str(source),
        "seed": seed,
        "near_duplicate_threshold": threshold,
        "similarity_method": "character TF-IDF cosine, char 3-5 grams, lowercase, accent stripping",
        "grouping": "connected components over exact text hashes and all near-duplicate pairs >= threshold",
        "near_duplicate_edges": near_pairs,
        "row_count": len(rows),
        "group_count": len(set(group_ids)),
        "largest_group_size": max(Counter(group_ids).values()),
        "split_row_counts": {split: len(partition_rows[split]) for split in ("train", "val", "test")},
        "split_group_counts": {split: len(split_groups[split]) for split in ("train", "val", "test")},
        "class_counts_by_split": {
            split: dict(sorted(Counter(str(row["primary_label"]) for row in partition_rows[split]).items()))
            for split in ("train", "val", "test")
        },
        "source_counts_by_split": {
            split: dict(sorted(Counter(str(row.get("origin", "<missing>")) for row in partition_rows[split]).items()))
            for split in ("train", "val", "test")
        },
        "group_overlap": False,
        "output_dir": str(output_dir),
        "rights_notice": "Local analysis output only. Source reuse/redistribution rights remain unverified.",
        "limitations": [
            "Lexical grouping at the selected threshold does not establish semantic independence or source-family independence.",
            "Several rare labels have very small evaluation support; grouped separation is not evidence of reliable generalization.",
            "Training and redistribution remain gated on source-specific rights confirmation.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("ml/datasets/panoptes_hf_merged_v1.jsonl"))
    parser.add_argument("--output-dir", type=Path, default=Path("ml/datasets/grouped_local"))
    parser.add_argument("--threshold", type=float, default=0.90)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--report", type=Path, default=Path("docs/grouped_dataset_split_stats.json"))
    args = parser.parse_args()
    result = create_split(args.dataset, args.output_dir, args.threshold, args.seed)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
