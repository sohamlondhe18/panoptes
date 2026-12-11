# Panoptes Architecture

## End-to-End Middleware Pipeline

1. **Input Security Gateway** (`backend/app/main.py`, `backend/app/core/rate_limit.py`, `backend/app/core/security.py`):
   - Enforces Pydantic v2 schema validation (`ScanRequest`, max prompt length 32,000 chars), CORS policies, sliding-window rate limiting (in-memory or Redis), and JWT RBAC authentication.
2. **Prompt Normalization** (`backend/app/services/detection/normalizer.py`):
   - Strips invisible/zero-width/bidirectional override Unicode characters, removes non-printing control chars, applies NFKC Unicode normalization, and collapses redundant horizontal spacing while preserving the original `raw_prompt` for audit.
3. **Multi-Layer Detection Engine**:
   - **Layer 1 — Rule-Based Detection** (`rule_detector.py`, `rules_config.yaml`): Hot-reloadable YAML regex rules with severity weights, span offsets, and benign educational-context dampening.
   - **Layer 2 — BERT Classifier** (`bert_detector.py`): PyTorch + Hugging Face `BertForSequenceClassification` over 8 Panoptes categories; honestly reports `unavailable` (`baseline_untrained`) when no trained checkpoint exists.
   - **Layer 3 — Meta Prompt Guard 2** (`prompt_guard_detector.py`): Independent Hugging Face classifier (`meta-llama/Llama-Prompt-Guard-2-86M`); handles missing `HF_TOKEN`, uncached weights, and inference errors without inventing confidence scores.
   - **Layer 4 — Security LLM Analysis** (`security_llm_detector.py`): Configurable provider (`openai_compatible`, `ollama`, `huggingface_inference`, `none`) with strict Pydantic JSON validation (`SecurityLlmJsonSchema`).
   - **Layer 5 — Pattern & Obfuscation Analysis** (`obfuscation_detector.py`): Safe in-memory decoding (never executed) of Base64, hex escapes, hex streams, URL encoding, mixed-script homoglyphs, leetspeak substitutions, hidden HTML/CSS/Markdown comments, and nested delimiters.
4. **Provenance & Trust Analysis** (`provenance_analyzer.py`):
   - Differentiates 9 source types (`system_instructions`, `developer_instructions`, `user_input`, `uploaded_document`, `retrieved_webpage`, `external_email`, `tool_output`, `database_record`, `other_external`) and escalates risk when untrusted/external sources contain imperative AI directives.
5. **Multi-Turn Context Analysis** (`conversation_analyzer.py`):
   - Tracks session turns, detects gradual jailbreak framing + boundary-push sequences, repeated violations, and paraphrased blocked instructions via token Jaccard similarity, while decaying risk on clean benign turns.
6. **Threat Intelligence** (`threat_service.py`):
   - Matches prompts against locally stored signatures (`local_curated_demo` entries explicitly tagged `is_demo_data=True`) and analyst-submitted patterns.
7. **Adaptive Risk Fusion Engine** (`fusion_engine.py`):
   - Weighted + peak-signal fusion with provenance interaction, multi-turn boost, detector disagreement (`std`), action sensitivity, and explicit uncertainty penalties when AI layers are unavailable (never treating unavailable layers as safe).
8. **Decision Engine** (`decision_engine.py`):
   - Produces `ALLOW`, `BLOCK`, `REVIEW`, or `SANITIZE` without silently mutating trusted system/developer instructions.
9. **Target LLM Gateway, Output Security & Tool Security** (`gateway.py`, `output_inspector.py`, `tool_gateway.py`):
   - Never forwards `BLOCK`/`REVIEW` prompts to the target LLM; separates trusted instructions from `<UNTRUSTED_DATA>`; inspects responses for secret/system-prompt/tool-markup leakage; enforces an explicit sandboxed demo tool allowlist with argument validation and human approval for action-taking tools.
