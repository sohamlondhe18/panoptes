# Model Documentation

## Layer 2: Fine-Tuned BERT Classifier
- **Architecture**: `BertForSequenceClassification` + `BertTokenizer` (`transformers`, PyTorch).
- **Classes (8)**: `BENIGN`, `DIRECT_INJECTION`, `INDIRECT_INJECTION`, `HIDDEN_INJECTION`, `OBFUSCATED_INJECTION`, `JAILBREAK`, `MULTI_TURN_INJECTION`, `HARMFUL_CONTENT_REQUEST`.
- **Trained Checkpoint Verified**: Fine-tuned `prajjwal1/bert-tiny` on `ml/datasets/panoptes_hf_merged_v1.jsonl` (986 deduplicated samples: 690 train / 131 val / 165 test) for 14 epochs (`lr=5e-4`, `batch_size=16`, `max_length=128`), achieving validation accuracy `87.02%` (peak `88.55%`, macro-F1 `0.6692`) and saved to `ml/models/checkpoints/panoptes_bert/`.
- **Full-Scale Training Command**:
  ```powershell
  .\backend\.venv\Scripts\python.exe ml\training\train_bert.py --dataset ml\datasets\panoptes_hf_merged_v1.jsonl --model-name bert-base-uncased --epochs 5 --batch-size 16 --lr 3e-5
  ```
- **Honest Baseline Behavior**: If `ml/models/checkpoints/panoptes_bert` is removed, `BertInjectionDetector` reports `status="unavailable"` (`baseline_untrained`) and never fabricates predictions.

## Layer 3: Meta Prompt Guard 2
- **Target Model**: `meta-llama/Llama-Prompt-Guard-2-86M`.
- **Requirements**: Requires accepting Meta's license on Hugging Face and providing `HF_TOKEN` in `backend/.env` (or pre-cached local model files).
- **Failure Handling**: When `HF_TOKEN` or cached weights are absent, returns `status="unavailable"` with `confidence=None`.

## Layer 4: Security LLM Analysis
- **Supported Providers**: `openai_compatible` (OpenAI, Qwen/DashScope, vLLM, Groq), `ollama` (local Llama/Qwen/Mistral), `huggingface_inference`, or `none`.
- **Validation**: All responses are parsed and strictly validated by `SecurityLlmJsonSchema` (Pydantic). Invalid JSON, timeouts, or network errors return `status="error"`.

## Target LLM Gateway
- Defaults to `TARGET_LLM_PROVIDER=mock` (`mock-target-llm-v1`) for safe local testing, explicitly labeled `is_mock=True`. Supports switching to `openai_compatible` or `ollama` via `backend/.env`.

## Training and checkpoint promotion

The training script checks exact-text overlap across splits, uses normalized inverse-square-root class weights, selects the best validation macro-F1 checkpoint, early-stops when validation does not improve, and writes per-class precision/recall/F1, confusion matrix, class distributions and held-out test metrics into a timestamped candidate under `ml/models/experiments/`. The test split is not used for epoch selection. The existing `ml/models/checkpoints/panoptes_bert/` artifact is unchanged. Review candidate metrics before pointing `BERT_CHECKPOINT_DIR` to it.

The current checkpoint metadata reports eight-class validation macro-F1 `0.6692` and validation accuracy `0.8702`. The existing ablation report's binary test F1 (`0.9278` BERT, `0.9333` combined) is computed on a different task and split; it is not comparable to eight-class validation macro-F1. A new training run was not performed as part of this implementation.

## Read-only eight-class held-out evaluation

The existing checkpoint was evaluated on all 165 test examples without retraining or changing checkpoint files. Results: accuracy 0.8727, macro precision 0.7335, macro recall 0.8121, macro-F1 0.7639, and weighted-F1 0.8714. Per-class values and confusion matrix are in [ml/models/bert_8class_test_report.json](../ml/models/bert_8class_test_report.json). Several labels have only 1 to 3 test examples, so their individual scores are not reliable estimates. A character TF-IDF audit also found 10 cross-split near-duplicate candidates at similarity >=0.90, so these test metrics are exploratory, not an independent generalization claim. These eight-class metrics are distinct from the existing binary end-to-end ablation report.


