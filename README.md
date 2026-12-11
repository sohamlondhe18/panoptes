# Panoptes â€” Intelligent Multi-Layer Prompt Injection Detection and Defence Platform

Panoptes is an end-to-end LLM security middleware platform protecting LLM applications against direct, indirect, hidden, obfuscated, jailbreak, and multi-turn prompt injection attacks, as well as harmful-content requests.

## Key Capabilities

- **5 Independent Detection Layers**:
  1. Hot-reloadable YAML Rule-Based Engine (`backend/app/services/detection/rules_config.yaml`) with educational-context false-positive dampening.
  2. Fine-Tuned PyTorch BERT Classifier (`BertForSequenceClassification`).
  3. Meta Prompt Guard 2 Integration (`meta-llama/Llama-Prompt-Guard-2-86M`).
  4. Configurable Security LLM Analyzer (`openai_compatible`, `ollama`, `huggingface_inference`) with strict Pydantic JSON validation.
  5. Safe Pattern & Obfuscation Analyzer (Base64, Hex, URL-encoding, mixed-script homoglyphs, leetspeak, zero-width chars, hidden HTML/Markdown).
- **Source Provenance & Trust Policies**: Differentiates system/developer instructions from untrusted user inputs, webpages, documents, emails, and tool/DB outputs.
- **Multi-Turn Context Analysis**: Detects gradual jailbreak escalation and repeated/paraphrased blocked attempts across conversation history.
- **Adaptive Risk Fusion & Decision Engine**: Produces explainable `ALLOW`, `BLOCK`, `REVIEW`, or `SANITIZE` decisions; never treats unavailable detectors as safe.
- **Target LLM Gateway, Output Security & Tool Security**: Isolates untrusted data, blocks secret/system-prompt leaks, and enforces an allowlisted sandboxed demonstration tool gateway with human approval.
- **10-Page Cybersecurity SOC Dashboard**: React + TypeScript + Tailwind + Recharts UI with dark/light themes.

## Windows PowerShell Quick Start

### 1. Backend
```powershell
cd backend
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 0.0.0.0 --port 8000
```

### 2. Frontend
```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

Open `http://localhost:5173` in your browser (API docs at `http://localhost:8000/api/v1/docs`).

### Local Demo Accounts
The development database seeds `admin` / `PanoptesAdmin!2026` and `analyst` / `PanoptesAnalyst!2026` for local evaluation. Change these credentials before sharing a development environment. For a deployment, set `APP_ENV=production`, provide a unique `JWT_SECRET_KEY`, and set `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, and `BOOTSTRAP_ADMIN_PASSWORD` to create the initial administrator. Production API routes require a valid JWT, and write operations enforce the user's role.

### 3. Docker Compose (local evaluation)
```powershell
docker compose config --quiet
docker compose up --build
```

Compose uses a development Postgres fallback password. It is not suitable for production. Current Docker runtime is **not yet verified**; see [`docs/DOCKER_DEPLOYMENT_VALIDATION.md`](docs/DOCKER_DEPLOYMENT_VALIDATION.md).

### 4. Railway

Railway deployment setup for the frontend, API, and PostgreSQL services is documented in [`docs/RAILWAY_DEPLOYMENT.md`](docs/RAILWAY_DEPLOYMENT.md). The project must be pushed to a Git host connected to Railway, and service secrets must be configured in Railway before deployment.

### Real providers and data-use limits

Prompt Guard requires model terms acceptance and `HF_TOKEN`; Security LLM and target LLM use independent settings in `backend/.env`. See [`docs/REAL_MODEL_PROVIDER_SETUP.md`](docs/REAL_MODEL_PROVIDER_SETUP.md). Mock target mode remains the default. Never put provider keys in frontend variables.

The merged dataset contains conflicting upstream license metadata and locally supplied records without documented reuse terms. Do not redistribute the dataset or model artifacts or train a new candidate until terms are confirmed; see [`docs/DATASET_LICENSE_AND_QUALITY_REPORT.md`](docs/DATASET_LICENSE_AND_QUALITY_REPORT.md). Generate the reproducible local grouped split with `.\backend\.venv\Scripts\python.exe ml\evaluation\create_grouped_dataset_split.py`; its outputs are ignored local data. See [`docs/GROUPED_DATASET_SPLIT_REPORT.md`](docs/GROUPED_DATASET_SPLIT_REPORT.md) and [`docs/FRESH_MODEL_EVALUATION_REPORT.md`](docs/FRESH_MODEL_EVALUATION_REPORT.md).

### 4. Dataset Preparation, BERT Training & Benchmarking
```powershell
# Only fetch/merge after verifying reuse rights for the source and derived artifacts.
.\backend\.venv\Scripts\python.exe ml\preprocessing\fetch_hf_dataset.py --dataset deepset/prompt-injections

# Create the grouped split; train only after all dataset rights are confirmed.
.\backend\.venv\Scripts\python.exe ml\evaluation\create_grouped_dataset_split.py
$env:HF_HUB_DISABLE_XET="1"
.\backend\.venv\Scripts\python.exe ml\training\train_bert.py --dataset ml\datasets\grouped_local\grouped_dataset.jsonl --model-name prajjwal1/bert-tiny --epochs 14

# Run ablation benchmark
.\backend\.venv\Scripts\python.exe ml\evaluation\run_benchmark.py
```

Training writes a timestamped candidate under `ml/models/experiments/`, selects by validation macro-F1, and does not overwrite the active checkpoint. Do not run training on the current merged corpus until every source's training rights are confirmed and the grouped split is approved. After clearance, use `ml/datasets/grouped_local/grouped_dataset.jsonl`; review any candidate before configuring `BERT_CHECKPOINT_DIR`.

### 5. Run Full Test Suite
```powershell
cd backend
.\.venv\Scripts\pytest.exe tests -v -p no:cacheprovider
```



See [docs/FINAL_HANDOVER_GUIDE.md](docs/FINAL_HANDOVER_GUIDE.md), [docs/BROWSER_SMOKE_TEST_REPORT.md](docs/BROWSER_SMOKE_TEST_REPORT.md), and [docs/FINAL_PRODUCTION_DEPLOYMENT_REPORT.md](docs/FINAL_PRODUCTION_DEPLOYMENT_REPORT.md) for setup and outstanding requirements. Panoptes remains a research prototype, not a production-certified service.
