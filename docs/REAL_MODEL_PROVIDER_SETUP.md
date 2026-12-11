# Real Model Provider Setup

Panoptes has three independent provider settings. Credentials belong in ignored `backend/.env` or an external secret manager, never in source, frontend variables, screenshots, or issue reports. Copy `backend/.env.example` only if `backend/.env` does not already exist.

## Prompt Guard

Existing variables:

```env
PROMPT_GUARD_ENABLED=true
PROMPT_GUARD_MODEL_ID=meta-llama/Llama-Prompt-Guard-2-86M
HF_TOKEN=your_scoped_hugging_face_token
```

1. Sign in to Hugging Face and open the [Prompt Guard 2 model page](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M).
2. Review the Llama 4 license and model access form on that page. Hugging Face asks for identity and organization details; review Meta/Hugging Face privacy and terms before submitting. Acceptance/access is an explicit human action. Panoptes does not bypass gated access.
3. Create a read-only token that has access to the model and set `HF_TOKEN` in `backend/.env`.
4. Restart the backend and sign in as an admin. Use **Models → Probe Prompt Guard** or `POST /api/v1/models/prompt-guard/probe`.
5. Submit benign and injection test prompts; inspect detector status, score interpretation, and `latency_ms`.

Without accepted access and token/cached weights, it reports `unavailable` with no benign score. Loading/inference is local Transformers/PyTorch; there is no separately configurable load/inference timeout. The detector truncates an input to 512 tokenizer tokens. Initial gated model download may take time. Errors remain detector errors/unavailable and are not converted to safe predictions.

## Security LLM

Select exactly one supported provider. For OpenAI-compatible services:

```env
SECURITY_LLM_ENABLED=true
SECURITY_LLM_PROVIDER=openai_compatible
SECURITY_LLM_BASE_URL=https://api.openai.com/v1
SECURITY_LLM_API_KEY=your_provider_key
SECURITY_LLM_MODEL=your_supported_model_id
SECURITY_LLM_TIMEOUT_SECONDS=15
```

The detector posts a chat-completions request to `{SECURITY_LLM_BASE_URL}/chat/completions`. It asks for the existing `SecurityLlmJsonSchema`; returned JSON is parsed and validated. Invalid JSON, missing required fields, HTTP errors, network errors, and timeouts produce `status=error` and unknown confidence. Missing credentials/provider configuration reports `unavailable`. There is no automatic retry. Latency is recorded on detector results. Provider status in the Models page describes configuration, not a live connectivity probe.

For Ollama, set `SECURITY_LLM_PROVIDER=ollama`, `SECURITY_LLM_MODEL` to a pulled local model, and `SECURITY_LLM_BASE_URL=http://localhost:11434` for a local backend. In Compose, use `http://host.docker.internal:11434` to reach Ollama on the host.

For Hugging Face Inference Providers, use a model served for chat completion, set `SECURITY_LLM_PROVIDER=huggingface_inference`, and configure:

```env
SECURITY_LLM_BASE_URL=https://router.huggingface.co/v1
SECURITY_LLM_MODEL=provider-supported/model-id
HF_TOKEN=token_with_Inference_Providers_permission
```

The integration posts to `{SECURITY_LLM_BASE_URL}/chat/completions`; it uses `SECURITY_LLM_API_KEY` if supplied, otherwise `HF_TOKEN`. Hugging Face documents this OpenAI-compatible router and token permission in its [chat-completions guide](https://huggingface.co/docs/inference-providers/en/tasks/chat-completion). The existing schema validation remains authoritative; provider-specific support and availability can vary.

## Target LLM

Mock mode stays the default for offline development:

```env
TARGET_LLM_PROVIDER=mock
TARGET_LLM_MODEL=mock-target-llm-v1
```

For an OpenAI-compatible target:

```env
TARGET_LLM_PROVIDER=openai_compatible
TARGET_LLM_BASE_URL=https://api.openai.com/v1
TARGET_LLM_API_KEY=your_provider_key
TARGET_LLM_MODEL=your_supported_model_id
TARGET_LLM_TIMEOUT_SECONDS=20
```

The gateway posts to `{TARGET_LLM_BASE_URL}/chat/completions`. For Ollama, select `TARGET_LLM_PROVIDER=ollama`, set the model and base URL (`http://localhost:11434` locally or `http://host.docker.internal:11434` from Compose). Ollama needs no API key in the current integration.

The gateway itself only sends `ALLOW` and `SANITIZE` decisions; `BLOCK` and `REVIEW` return without constructing a provider request. Successful target responses pass through output security before being returned and are recorded with the scan. Provider timeout/HTTP failures return `executed=false` and no response body. No retries are performed. A provider may charge for requests; check its pricing and data-retention terms before enabling it.

## Secret and data handling

- `backend/.env` is ignored by Git and excluded from Docker build contexts. Compose loads it at runtime, not into the image.
- `frontend/src` uses only a public API base URL; do not put provider keys in `VITE_*` values.
- The Models endpoint returns masked API keys and only a boolean for Hugging Face token configuration. Structured logging redacts common key/token formats.
- Provider status/latency is observed on actual detector/target results. No status endpoint proves credentials work until a probe/scan is actually made.
- Do not include live user secrets in provider smoke tests. External provider calls disclose the test prompt to that provider.

## Live validation status

This workspace has not been given provider credentials or model-term acceptance. No real provider request was attempted. Mock-based request, timeout, HTTP, schema, forwarding, and Prompt Guard score-mapping tests are run separately and documented in `FINAL_INTEGRATION_TEST_REPORT.md`.
