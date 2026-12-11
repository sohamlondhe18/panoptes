# Panoptes Final Handover Guide

Panoptes is a research prototype with local backend/frontend checks and mocked provider tests. Docker runtime, PostgreSQL production deployment, live providers, and external dataset rights are not verified. Do not describe it as production-ready until the blocked checklist items are closed.

## 1. Local Windows setup

Prerequisites: Python 3.11+, Node.js 20+, and repository-local backend venv/frontend dependencies.

Terminal 1, from repository root:

```powershell
Set-Location backend
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
if (-not (Test-Path .venv)) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```

Terminal 2, from repository root:

```powershell
Set-Location frontend
npm.cmd ci
npm.cmd run dev
```

If dependencies are already installed, skip the install commands. Never overwrite an existing `.env` with the example file.

## 2. Environment configuration

Development defaults use SQLite, local anonymous dashboard/API access, mock target mode, and no provider credentials. Public user registration is disabled by default. The seeded local evaluation accounts are listed in `docs/installation.md`; change them before sharing any instance.

For production, do not use the sample development `.env`. Set `APP_ENV=production`, `DEBUG=false`, a unique 32+ byte `JWT_SECRET_KEY`, PostgreSQL `DATABASE_URL`, explicit HTTPS `CORS_ORIGINS`, strong bootstrap admin values, `PUBLIC_REGISTRATION_ENABLED=false`, and secret-manager-backed provider/encryption values as needed. Production configuration rejects SQLite, wildcard CORS, debug mode, weak JWT keys, short bootstrap passwords, and public registration. The Compose Postgres fallback credentials are for local evaluation only.

## 3. Docker startup

Start Docker Desktop using Linux containers, then from the repository root:

```powershell
docker info
docker compose config --quiet
docker compose up --build
docker compose ps
docker compose logs --tail=100 backend
```

Local URLs: dashboard `http://localhost:5173`; API docs `http://localhost:8000/api/v1/docs`; health `http://localhost:8000/api/v1/health`. Compose runs Alembic before Uvicorn, waits for healthy PostgreSQL/Redis, and stores DB/Redis data in named volumes. Ports bind to loopback.

Docker currently cannot be run-tested in this session: the Docker client works, but the Desktop engine pipe is missing. See `docs/DOCKER_DEPLOYMENT_VALIDATION.md`. Do not remove volumes to troubleshoot a database with user data.

## 4. Model providers

Keep target mode `mock` for offline demonstrations. For actual provider setup, follow `docs/REAL_MODEL_PROVIDER_SETUP.md` and use only the existing variables in `backend/.env` or a secret manager.

- Prompt Guard needs explicit Hugging Face model access and `HF_TOKEN`.
- Security LLM supports OpenAI-compatible, Ollama, or Hugging Face Inference Providers.
- Target LLM supports mock, OpenAI-compatible, or Ollama.

This checkout has no live provider credentials or recorded terms acceptance. Do not paste API keys into this guide, frontend config, or chat. External model calls send prompt data to the selected provider and may incur cost.

## 5. Database and migrations

Local SQLite migration:

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic current
```

The Compose backend also runs migrations at container startup. Clean SQLite migration was exercised; PostgreSQL migration, populated legacy upgrade, backup/restore, connection-pool sizing, and least-privilege runtime DB roles remain unverified.

## 6. Tests and builds

From `backend`:

```powershell
.\.venv\Scripts\pytest.exe tests -v -p no:cacheprovider
```

From `frontend`:

```powershell
npm.cmd run build
```

The latest backend run passed 53 tests with one third-party deprecation warning; details are in `docs/FINAL_INTEGRATION_TEST_REPORT.md`. Frontend TypeScript/Vite production build passed previously with a large-chunk warning. Docker/browser smoke tests are not included in those results.

The local API health endpoint and frontend `/login` route returned HTTP 200 using an isolated migrated SQLite smoke database. This does not count as browser testing. For research splitting, run `.\backend\.venv\Scripts\python.exe ml\evaluation\create_grouped_dataset_split.py` from the repository root. It writes ignored local data and statistics; unresolved dataset rights still block training and redistribution. Read `docs/GROUPED_DATASET_SPLIT_REPORT.md` and `docs/FRESH_MODEL_EVALUATION_REPORT.md` before any training.

## 7. Dashboard access and demonstration

Open `http://localhost:5173`, sign in using a local seeded account from installation docs, and demonstrate:

1. Submit a benign request from Live Scanner and inspect detector availability, provenance, fusion rationale, and decision.
2. Submit a direct injection and confirm BLOCK and no target forwarding.
3. Submit an educational security question and confirm the educational context adjustment is visible.
4. Open Conversations to inspect saved turns; use a second account to demonstrate ownership isolation if you create one with registration explicitly enabled only in trusted development.
5. Review Threat Intelligence, Model Management, Evaluation, Dataset Management, Audit Logs, and Settings. API behavior is covered selectively by tests; every page has not passed a live browser smoke test.

The ten pages are Overview, Live Scanner, Attack Analysis, Conversations, Threat Intelligence, Model Management, Evaluation, Dataset Management, Audit Logs, and Settings. A page rendering is not evidence that every control has been smoke-tested.

## 8. Known limitations and external requirements

- Docker Desktop is required to verify Compose, PostgreSQL/Redis, migrations, health checks, logs, and persistence.
- Provider credentials and accepted terms are required for live Prompt Guard/Security LLM/target verification. Mock contract tests do not establish real provider availability.
- Deepset's current card shows conflicting license metadata; user-provided and curated corpora lack complete source/permission records. Do not redistribute the merged data or derived artifacts until terms are resolved.
- Exact hashes are split-disjoint, but a character-similarity audit found 10 cross-split near-duplicate candidates. Existing classifier metrics are exploratory; build a grouped, independent test split before checkpoint promotion.
- Several labels have only 1�3 examples in the test split; class metrics are unstable. Risk-fusion thresholds are hand-chosen, not calibrated.
- Prompt Guard scores at most the first 512 tokenizer tokens and has no separately configured local load/inference timeout.
- Security/target provider retry policy is zero retries. Models status describes provider configuration, not a live health probe.
- Auth-specific rate limit is process-local; enforce shared throttling at a trusted proxy for multi-worker deployments.
- Analyst-authored regexes have configurable execution/size limits; a timeout returns an unknown/error result and should be reviewed. Prompt encryption covers raw fields only; normalized text/evidence remain plaintext and key rotation requires an external re-encryption plan.
- Compose's database account/password are development defaults; production requires least-privilege DB credentials, secret management, backups, TLS/proxy, image/resource review, and deployment-specific configuration.

## 9. Handover references

- Reproduce the dataset counts and near-duplicate screen from repository root: `.\backend\.venv\Scripts\python.exe ml\evaluation\audit_dataset_quality.py --dataset ml\datasets\panoptes_hf_merged_v1.jsonl --threshold 0.90 --output docs\dataset_quality_audit.json`.

- `docs/FINAL_VALIDATION_PLAN.md`
- `docs/DOCKER_DEPLOYMENT_VALIDATION.md`
- `docs/REAL_MODEL_PROVIDER_SETUP.md`
- `docs/DATASET_LICENSE_AND_QUALITY_REPORT.md`
- `docs/FINAL_INTEGRATION_TEST_REPORT.md`
- `docs/PRODUCTION_READINESS_CHECKLIST.md`
- `docs/FINAL_COMPLETION_REPORT.md`- `docs/GROUPED_DATASET_SPLIT_REPORT.md`
- `docs/FRESH_MODEL_EVALUATION_REPORT.md`
- `docs/BROWSER_SMOKE_TEST_REPORT.md`
- `docs/FINAL_PRODUCTION_DEPLOYMENT_REPORT.md`




