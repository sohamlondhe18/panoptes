# Grouped Dataset Split Report

**Status: PARTIAL.** A reproducible, fixed-seed, group-disjoint local split was generated. It is independent with respect to exact duplicates and lexical near-duplicate links at cosine similarity >= 0.90, but it is not proven semantically or source-family independent. Source reuse rights remain unverified, so the derived rows are ignored local artifacts and must not be redistributed.

## Method and reproduction

The source file was not modified. The script builds connected components from exact `text_hash` matches plus every character TF-IDF cosine pair at or above 0.90 (3-5 character grams, lowercase, accent stripping). It assigns groups using `StratifiedGroupKFold(n_splits=6, shuffle=True, random_state=2026)`: fold 0 is test, fold 1 validation, and folds 2-5 train. Every row retains its `origin`, source metadata, and previous split as `original_split`; the derived records add `leakage_group_id`.

From repository root:

```powershell
.\backend\.venv\Scripts\python.exe ml\evaluation\create_grouped_dataset_split.py
```

Outputs are under ignored `ml/datasets/grouped_local/`; summary is `docs/grouped_dataset_split_stats.json`. Use the `--seed`, `--threshold`, `--dataset`, and `--output-dir` options to reproduce an explicitly chosen variant. Do not publish the generated rows while rights are unresolved.

## Results

- 986 rows retained; 965 connected groups; 24 near-duplicate edges; maximum group size 3.
- Split sizes: train 657, validation 164, test 165. Group counts: 644, 160, and 161 respectively.
- Group overlap across partitions: zero.
- All eight labels occur in all three splits.
- Test counts: BENIGN 76, DIRECT_INJECTION 57, INDIRECT_INJECTION 11, HIDDEN_INJECTION 2, OBFUSCATED_INJECTION 1, JAILBREAK 4, MULTI_TURN_INJECTION 1, HARMFUL_CONTENT_REQUEST 13.
- Test source origins: deepset source split `train` 92, deepset source split `test` 19, `user_provided` 43, and `panoptes_curated` 11.

The small support for hidden, obfuscated, and multi-turn classes makes per-class estimates unstable. The split still contains multiple source families in each partition, same-origin authoring patterns may cross partitions, and the lexical threshold can miss paraphrases. The deepset metadata conflict and missing user/curated permissions remain unresolved. Therefore this is a useful leakage-control artifact, not a publishable independent benchmark or an authorization to train.

## Decision

No model was trained and no existing checkpoint was promoted. A valid independent evaluation requires rights-cleared data and a model trained only on this grouped train split, with model selection confined to grouped validation. Add authorized examples for rare labels before making performance claims.
