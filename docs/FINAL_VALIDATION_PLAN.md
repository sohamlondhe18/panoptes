# Panoptes Final Validation Plan

**Status key:** PASS = command or behavior verified; PARTIAL = implementation exists, verification incomplete; BLOCKED = external service, credential, or human decision is required; TODO = local work remains.

## Remaining tasks and current status

| Task | Current status | Dependencies / prerequisites | Validation command or method | Evidence required |
|---|---|---|---|---|
| Docker Compose configuration and deployment | BLOCKED at runtime: `docker compose config --quiet` passes, but daemon pipe is missing. Compose topology is Postgres, Redis, backend, frontend; health/restart/loopback hardening is configured. | Start Docker Desktop Linux engine. Existing `backend/.env`; network/image pulls. | `docker compose config --quiet`; `docker compose up --build`; `docker compose ps`; `docker compose logs --tail=100 backend`; health/API checks. | Four healthy services; backend Alembic log; `/api/v1/health`; dashboard/API requests succeed. |
| PostgreSQL migration and persistence | PARTIAL: clean SQLite migration passed; PostgreSQL not run. | Docker daemon or a disposable PostgreSQL instance. | `docker compose exec backend alembic current`; `docker compose exec backend alembic upgrade head`; restart backend and inspect rows/health. | Alembic head recorded, DB health true, persistence after restart. Never reset existing DB volumes. |
| Provider mock success/failure matrix | PASS for tested contracts: success, missing credentials, 401/429/503, connection failure, timeout, malformed JSON/schema, Prompt Guard score mapping, target gating and target errors. | Existing Python test environment; deterministic HTTP mocks. | `Set-Location backend; .\.venv\Scripts\pytest.exe tests -q -p no:cacheprovider` (53 passed). | Unit tests for each provider success, auth/HTTP errors, timeout, malformed JSON/schema, and fail-closed target forwarding. |
| Live Prompt Guard | BLOCKED: gated model access has not been authorized/configured. | Human accepts Hugging Face model terms and creates a scoped token; model download/network. | Configure `HF_TOKEN`; use model probe and a non-sensitive sample. | Probe success, model ID, latency and status; no token in logs. |
| Live Security LLM | BLOCKED: no provider credential supplied. | Human selects supported provider and supplies key/endpoint/model in ignored `backend/.env`. | Provider-specific smoke request, then mock failure suite. | Valid schema result, latency; invalid key/timeout remains error/unavailable, never benign-by-default. |
| Live target LLM | BLOCKED: no provider credential supplied. | Human selects supported target endpoint/model and key. | Mock and provider tests; scan ALLOW and BLOCK/REVIEW with request spy; verify output inspection. | ALLOW reaches provider; BLOCK/REVIEW does not; timeout/error surfaced safely; output inspection runs. |
| Dataset rights and redistribution | BLOCKED/PARTIAL: deepset card has conflicting license metadata; user-provided records have no rights record. | Human confirms terms with deepset and provides source/permission for user data. | Review source-specific records and upstream card; no redistribution while unverified. | Written confirmation/attribution and license record, or remove/restrict source from redistributed artifacts. |
| Dataset statistical quality | PARTIAL: 986 rows; all required fields and labels checked, exact hash overlap is zero, but 10 lexical near-duplicate pairs cross splits and rare classes remain tiny. | Existing JSONL and local Python environment. | Recompute per-class/split, hash overlap, semantic-similarity audit; review labels manually. | Reproducible report and review record; no copied examples or cross-split leakage. |
| Ten-page dashboard smoke test | TODO: TypeScript/build pass; no browser-backed API smoke test. | Running API + frontend; seeded account/data; browser. | Visit pages from login session; exercise load/empty/error/filter/actions/navigation. | Page-by-page evidence and browser console free of app errors. |
| End-to-end security scenarios | PARTIAL: existing API tests cover representative scans and decisions; expand all categories and target/tool flows. | Test DB and mock provider fixtures. | `cd backend; .\.venv\Scripts\pytest.exe tests -v -p no:cacheprovider`. | Decision plus proof whether provider/tool was called; BLOCK/REVIEW forwarding denied. |
| Production security checklist | PARTIAL: JWT, role policy, opt-in signup, encryption, rate limits implemented; deployment controls unverified. | Human production choices, secret manager, PostgreSQL, reverse proxy. | Review CORS/origin, secret injection, DB role, backup/restore, key lifecycle, public ports, non-root container. | Completed checklist with evidence; no production secrets in repo/logs. |
| Frontend bundle / error states | PARTIAL: build passes; main chunk ~723 kB; page-level error/empty handling inconsistent. | Local frontend dependencies. | `cd frontend; npm.cmd run build`; dashboard smoke test. | Build and page-level observations; split bundle if practical. |

## External credentials and human decisions

- Hugging Face account: accept the terms for `meta-llama/Llama-Prompt-Guard-2-86M`; create a least-privilege token and put it only in `backend/.env` as `HF_TOKEN`.
- Select a Security LLM provider, model, base URL, and credentials (`SECURITY_LLM_PROVIDER`, `SECURITY_LLM_MODEL`, `SECURITY_LLM_BASE_URL`, `SECURITY_LLM_API_KEY`).
- Select a target provider/model/base URL and credentials (`TARGET_LLM_PROVIDER`, `TARGET_LLM_MODEL`, `TARGET_LLM_BASE_URL`, `TARGET_LLM_API_KEY`).
- Confirm whether the merged dataset may be redistributed: upstream deepset metadata currently conflicts; user-provided dataset source and reuse permission are undocumented. Until confirmed, keep those rows internal and do not redistribute them.
- Decide production frontend origin(s), proxy/TLS, DB backup location/retention, and how bootstrap/admin and Fernet keys will be provisioned/rotated.

## Commands

From repository root, safe config validation (does not print resolved environment values):

```powershell
docker --version
docker compose version
docker info
docker compose config --quiet
docker compose up --build
```

After Docker starts:

```powershell
docker compose ps
docker compose logs --tail=100 backend
Invoke-RestMethod http://localhost:8000/api/v1/health
Invoke-WebRequest http://localhost:5173
```

Local regression checks:

```powershell
Set-Location backend
.\.venv\Scripts\pytest.exe tests -q -p no:cacheprovider
.\.venv\Scripts\python.exe -m alembic upgrade head
Set-Location ..\frontend
npm.cmd run build
```

Do not run destructive volume deletion or database reset commands against existing data.



