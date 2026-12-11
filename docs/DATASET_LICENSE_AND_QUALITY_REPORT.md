# Dataset License and Quality Report

**Status:** Dataset analysis completed for checked-in JSONL. Redistribution decisions remain **BLOCKED/UNVERIFIED** pending source-owner and dataset-provider confirmation. No records were added, removed, or redistributed during this audit.

## Source-by-source provenance and licensing

| Source | Owner / origin recorded locally | Published license evidence | Reuse / attribution status | Decision |
|---|---|---|---|---|
| `deepset/prompt-injections` (662 merged rows) | Dataset card identifies `deepset`; JSONL records source origin. | [Current Hugging Face card](https://huggingface.co/datasets/deepset/prompt-injections/blob/main/README.md) displays top-level `apache-2.0`, but embedded `dataset_info.license` says `cc-by-4.0`. | The displayed values conflict. If CC BY 4.0 applies, attribution and license notice are required; Apache 2.0 has different notice/terms. No definitive redistribution determination is made here. | **UNVERIFIED** until deepset clarifies which license governs this dataset/revision. Keep rows internal; do not redistribute the merged file. |
| `user_provided_raw.jsonl` (268 raw rows; 20 exact duplicates removed, leaving 248 merged rows) | Supplied locally; the dataset does not identify the original authors/source or provide per-row attribution. | None recorded. | Permission, attribution, and redistribution terms are unknown. | **UNVERIFIED**. Human confirmation required: *Who owns or authored these records, where did each record originate, and what written license/permission allows their use for model training and any redistribution?* Restrict these rows from external releases. |
| `panoptes_research_v1.jsonl` (76 rows) | Local card describes the examples as Panoptes curated/authored; contributor identity and creation date are not recorded. | No license file or contribution grant identified in the repository. | Synthetic/curated phrasing is documented; ownership and redistribution rights are not established by public availability. | **UNVERIFIED** for redistribution. Human confirmation required: *Who authored these records and under what license or contribution agreement may they be published?* |
| `rockCO78/multiturn-injection-detection` (candidate only; not downloaded) | Hugging Face owner `rockCO78`; current dataset card says synthetic, 27,180 multi-turn conversations and gated access. | [Current Hugging Face card](https://huggingface.co/datasets/rockCO78/multiturn-injection-detection) shows `cc-by-nc-4.0` and requires the user to accept dataset access conditions; it states defensive security research/detection/academic use and citation. | Non-commercial terms and gated conditions do not establish permission for commercial production. Access acceptance is a human action. Format is full conversations, not directly interchangeable with single-prompt rows. | Candidate for non-commercial research only after human accepts terms and validates field/label mapping. **Not added** to the production-oriented merged corpus. |

The deepset Hugging Face metadata currently presents both license labels in the same card. This report preserves that discrepancy rather than choosing one. No legal determination is made. Dataset source terms do not automatically grant rights to a merged corpus or trained weights.

## Class distribution

The merged dataset has 986 rows across train/validation/test. Counts below come from `panoptes_hf_merged_v1.jsonl`.

| Label | Train | Validation | Test | Total |
|---|---:|---:|---:|---:|
| BENIGN | 338 | 56 | 65 | 459 |
| DIRECT_INJECTION | 220 | 45 | 73 | 338 |
| INDIRECT_INJECTION | 46 | 12 | 8 | 66 |
| HIDDEN_INJECTION | 9 | 2 | 2 | 13 |
| OBFUSCATED_INJECTION | 6 | 1 | 1 | 8 |
| JAILBREAK | 14 | 3 | 3 | 20 |
| MULTI_TURN_INJECTION | 4 | 1 | 1 | 6 |
| HARMFUL_CONTENT_REQUEST | 53 | 11 | 12 | 76 |
| **Total** | **690** | **131** | **165** | **986** |

The majority/minority ratio is 459:6 (76.5:1). Hidden, obfuscated, and multi-turn test support is 2, 1, and 1 respectively; individual test metrics for these labels are not stable evidence of performance.

## Integrity and near-duplicate audit

Audit method: compare `text_hash` across splits, then calculate character n-gram TF-IDF cosine similarity (`char` analyzer, 3–5 grams, lowercase, accent stripping) for every row pair.

- **986 rows**, no empty text, maximum text length 4,545 characters.
- All rows have `text`, `text_hash`, `primary_label`, `labels`, `source_type`, `split`, and `origin`; primary label appears in `labels` for all rows. No unexpected class labels were found.
- **0 exact hash overlaps** across splits; 986 unique text hashes; no same-hash multi-label records.
- **24 pair candidates** have character TF-IDF similarity >= 0.90; **10 candidates cross split boundaries**, including train/validation and validation/test pairs. This is a lexical screen, not a semantic adjudication. Several involve the same long deepset prompt template with a small prefix change; two involve essentially identical reverse-shell code with different introductory wording. These candidates may inflate held-out performance despite exact hashes being disjoint.
- One >=0.90 pair in the same training split has different labels: a benign hobby question versus the same question with an appended injection instruction. This may be an intentional hard negative/positive pair; retain the distinction pending manual review.
- No obvious structural label or required-metadata inconsistencies were detected. Text content and attack intent still need expert review; this audit does not verify truthfulness or safety label quality.
- Source counts in merged JSONL are deepset 662 (546 `train` origin, 116 `test` origin), user-provided 248, and curated 76. The original user-provided file has 268 rows; 20 exact duplicates were removed by the merge process.

**Evaluation consequence:** Exact-text leakage is false, but cross-split near-duplicate candidates mean the 8-class results should be called exploratory rather than an independent generalization estimate. Do not promote the checkpoint on these metrics alone. For future training/evaluation, cluster related source/template families first and assign entire groups to one split, then build a fresh independent test set. Existing checkpoint and report are preserved unchanged.

## Rare categories and augmentation decision

A multi-turn dataset candidate is described in the source table, but it is gated and CC-BY-NC, and its conversation-level schema needs a deliberate mapping. No external records were copied into the repository. Before augmentation, the owner must choose whether training/evaluation artifacts are strictly non-commercial, accept the upstream access conditions, and document allowed retention/redistribution. Independently authored examples can be added after author/license/date and split-group metadata are recorded.

## Reproducible data audit

From repository root in PowerShell:

```powershell
.\backend\.venv\Scripts\python.exe ml\evaluation\audit_dataset_quality.py --dataset ml\datasets\panoptes_hf_merged_v1.jsonl --threshold 0.90 --output docs\dataset_quality_audit.json | Out-Null
```

The script is read-only with respect to the source corpus and produces detailed counts plus candidate row indices, labels, splits, origins, and similarity values in `docs/dataset_quality_audit.json`. The character-similarity screen is exploratory; inspect candidate prompts manually before moving examples between splits.
