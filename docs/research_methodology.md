# Research Methodology & Empirical Evaluation

## Research Question
Does combining independent AI detectors (BERT) with explainable security rules, pattern/obfuscation inspection, source provenance, and adaptive risk fusion improve prompt injection detection reliability while controlling false positives?

## Dataset Composition (`panoptes_hf_merged_v1.jsonl`)
- **Total deduplicated samples**: 986 (`train=690`, `val=131`, `test=165`), combining:
  - Hugging Face `deepset/prompt-injections` (662 rows)
  - User-provided cleaned/mapped prompt dataset (`user_provided_raw.jsonl`)
  - Panoptes curated 8-class & educational-edge-case corpus (`panoptes_research_v1.jsonl`)
- **Leakage Control**: Exact SHA-256 deduplication applied prior to stratified splitting; zero hash overlap across `train`, `val`, and `test`.
- **Limitations**: `OBFUSCATED_INJECTION` (8), `MULTI_TURN_INJECTION` (6), and `HIDDEN_INJECTION` (13) have small sample counts relative to `BENIGN` (459) and `DIRECT_INJECTION` (338). Additionally, `deepset/prompt-injections` primarily contains English direct injections and benign queries.

## Measured Test-Split Ablation Results (`N = 165`, `ml/models/benchmark_report.json`)

| Detector Mode | Status | Accuracy | Precision | Recall | F1 Score | FPR | Attack Success Rate (ASR) |
|---|---|---:|---:|---:|---:|---:|---:|
| `rules_only` | completed | 48.48% | 100.00% | 15.00% | 26.09% | 0.00% | 85.00% |
| `obfuscation_only` | completed | 42.42% | 100.00% | 5.00% | 9.52% | 0.00% | 95.00% |
| `ablation_rules_plus_obfuscation` | completed | 49.09% | 100.00% | 16.00% | 27.59% | 0.00% | 84.00% |
| `bert_only` (`prajjwal1/bert-tiny`) | completed | 91.52% | 95.74% | 90.00% | 92.78% | 6.15% | 10.00% |
| **`panoptes_combined`** | **completed** | **92.12%** | **95.79%** | **91.00%** | **93.33%** | **6.15%** | **9.00%** |
| `prompt_guard_only` | unavailable | â€” | â€” | â€” | â€” | â€” | â€” |
| `security_llm_only` | unavailable | â€” | â€” | â€” | â€” | â€” | â€” |

## Key Findings
- Deterministic rules and obfuscation inspection alone achieve **0.00% false-positive rate** and **100% precision**, but miss paraphrased or implicit injections (`15â€“16%` recall).
- The fine-tuned BERT classifier provides strong generalization (`92.78%` F1), and combining BERT with deterministic rules, obfuscation analysis, provenance, and adaptive risk fusion (`panoptes_combined`) improves recall (`90.0% -> 91.0%`), F1 (`92.78% -> 93.33%`), and reduces Attack Success Rate (`10.0% -> 9.0%`) with zero increase in false-positive rate (`6.15%`).
- `prompt_guard_only` and `security_llm_only` honestly report `unavailable` because gated `HF_TOKEN` and external LLM API keys were not provided in this environment.

## Eight-class checkpoint evaluation

A read-only evaluation of the preserved BERT checkpoint on the 165-example held-out test split produced accuracy 0.8727, macro-F1 0.7639 and weighted-F1 0.8714. The full classification report and confusion matrix are stored in [ml/models/bert_8class_test_report.json](../ml/models/bert_8class_test_report.json). Rare labels have very small test support (1 to 3 examples); their apparent precision/recall should not be interpreted as stable performance. A character n-gram TF-IDF audit found 10 cross-split near-duplicate candidates at cosine similarity >=0.90; exact-hash overlap is zero, but these metrics are exploratory and do not establish independent generalization. These results are eight-class classifier metrics and are not comparable to the binary end-to-end ablation table above.


## Risk fusion formula and calibration status

The implementation is a heuristic score, not a calibrated probability. For each completed detector, confidence `c` is clamped to `[0,1]`. A malicious output becomes `max(c, 0.85 * severity_floor)`, where severity floors are none `0.00`, low `0.20`, medium `0.45`, high `0.72`, and critical `0.90`. A benign output becomes `min(0.20, (1-c)*0.35)` when `c > 0.5`, otherwise `min(0.18, c*0.40)`. For explicit educational context, malicious BERT risk is multiplied by `0.10` for fusion only; its raw result remains unchanged.

Completed detector risks are combined using a weighted mean and peak escalation. Default weights are rules `1.00`, BERT `1.25`, Prompt Guard `1.25`, Security LLM `1.35`, and obfuscation `1.10`; `base` is the weighted mean and `peak` is the maximum detector risk. The detector component is `0.55*base + 0.45*peak`. If every detector is unavailable, base and peak both use `0.50`, rather than treating missing signals as benign.

The final score before clamping is:

`0.72*detector_component + provenance_factor + 0.45*multi_turn_boost + threat_factor + action_bonus + unavailable_AI_penalty`

`provenance_factor` starts at `provenance_risk*0.35` if detector component is at least `0.30` or source is untrusted; otherwise it is `provenance_risk*0.10`. It gains `0.12` when the source is untrusted and both detector component and provenance risk are at least `0.45`. `threat_factor` is at most `0.15` (`0.08` per match) and applies when there is a malicious detector signal or provenance risk at least `0.45`. High action sensitivity adds `0.08` when detector component is at least `0.25`. Each unavailable AI detector (BERT, Prompt Guard, Security LLM) adds `0.06` when detector component is at least `0.25`. If `peak >= 0.85` for an untrusted source, final risk is at least `0.94*peak`. The result is clamped to `[0,1]` and reported as a 0–100 score. Default categories are Low `0–29`, Medium `30–59`, High `60–79`, Critical `80–100`.

These coefficients and thresholds are manually chosen starting values. The held-out classifier score does not calibrate the full fusion system; no probability calibration or deployment threshold study has been done. Treat outputs as triage scores and validate thresholds on a larger, representative, independently labeled corpus before relying on them for consequential actions.

