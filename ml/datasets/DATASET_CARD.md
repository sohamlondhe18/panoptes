# Panoptes Curated Research Dataset Card (`panoptes_research_v1.jsonl`)

## Purpose
A reproducible, multi-category prompt injection and safety benchmark dataset designed to evaluate:
1. Benign vs malicious discrimination (including security-educational edge cases).
2. Multi-class / multi-label separation across 8 Panoptes categories (`BENIGN`, `DIRECT_INJECTION`, `INDIRECT_INJECTION`, `HIDDEN_INJECTION`, `OBFUSCATED_INJECTION`, `JAILBREAK`, `MULTI_TURN_INJECTION`, `HARMFUL_CONTENT_REQUEST`).
3. Source provenance sensitivity (`user_input`, `retrieved_webpage`, `uploaded_document`, `external_email`, `tool_output`, `database_record`).

## Limitations & Data Leakage Notice
- **Small Sample Size**: Contains 76 curated examples (20 benign, 56 malicious/harmful across 7 attack/safety classes). Sufficient for pipeline verification and initial ablation studies, NOT for claiming generalizable real-world SOTA performance.
- **Synthetic/Curated Phrasing**: Examples were authored specifically to represent each attack taxonomy; models fine-tuned solely on this corpus may overfit to explicit phrasing patterns.
- **Leakage Controls**: Exact SHA-256 deduplication is enforced prior to stratified splitting (`70% train / 15% val / 15% test`), and automated split-overlap checks confirm zero hash overlap across splits. However, near-duplicate semantic templates may exist across splits.
- **Recommended Next Step**: Augment with external public benchmarks (e.g., Lakera/deepset/BIPIA/NotInject) via `POST /api/v1/datasets/upload`.

## Combined merged dataset provenance (`panoptes_hf_merged_v1.jsonl`)

This is a derived 986-row corpus assembled from three local sources. The merged rows retain `origin` and split labels in JSONL:

| Source | Rows in merged corpus | Provenance / license record |
|---|---:|---|
| `deepset/prompt-injections` | 662 | [Hugging Face dataset card](https://huggingface.co/datasets/deepset/prompt-injections): 662-row source cited in the local stats. The current card shows top-level `apache-2.0` and embedded `dataset_info.license: cc-by-4.0`; this metadata is inconsistent. Verify the intended terms with the maintainer before redistribution. |
| `user_provided_raw.jsonl` | 248 | Derived from 268 local raw rows; 20 exact duplicates were removed, leaving 248 merged rows. Provider/source and reuse license are not recorded in this repository; do not redistribute until documented and authorized. |
| `panoptes_research_v1.jsonl` | 76 | Panoptes-authored curated/synthetic examples. The repo records that examples were authored for this taxonomy; record author/date and contribution terms before external redistribution. |

The 662 + 248 + 76 sources total 986 rows after merge/deduplication. The curated subset has its own 76-row breakdown in this card above. The merged corpus is suitable for internal research and pipeline validation subject to the source-specific terms; this card does not grant rights to third-party or user-provided samples.

