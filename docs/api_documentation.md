# API Documentation

Interactive OpenAPI / Swagger UI is available at `http://localhost:8000/api/v1/docs`.

## Endpoints

The dashboard signs in through `/auth/login` and sends the returned bearer token with API requests. In production, all API routes require a valid token except health, login and viewer registration. Platform policy changes and model reload/probe require `admin`; scans, review, threat/dataset management, evaluation and tool requests require `analyst` or `admin`; action-tool approval requires `admin`. Development mode permits anonymous local API use unless `AUTH_REQUIRED_FOR_READS=true`.

### Health & Authentication
- `GET /api/v1/health` — Database connectivity, dialect, and live detector availability summary.
- `POST /api/v1/auth/login` — Authenticate username/password and receive a JWT access token.
- `POST /api/v1/auth/register` — Register a new `viewer` user.
- `GET /api/v1/auth/me` — Return the authenticated user profile.

### Scanning & Decisions
- `POST /api/v1/scan` — Run the full Panoptes pipeline on a prompt with provenance and optional Target LLM forwarding.
- `POST /api/v1/scan/conversation` — Run a multi-turn conversation-aware scan, updating session accumulated risk.
- `GET /api/v1/scans` — List recent scans with filtering by `category`, `decision`, and `search`.
- `GET /api/v1/scan/{scan_id}` — Retrieve full layer-by-layer scan results, highlighted spans, and decision rationale.
- `POST /api/v1/scan/{scan_id}/review` — Analyst adjudication (`ALLOW` or `BLOCK`) for `REVIEW` decisions.

### SOC Operations & Intelligence
- `GET /api/v1/dashboard/overview` — Real aggregated scan counts, risk/category distributions, recent events, and detector status.
- `GET /api/v1/threats` / `POST /api/v1/threats` / `PUT /api/v1/threats/{id}` / `DELETE /api/v1/threats/{id}` — Manage Threat Intelligence entries.
- `GET /api/v1/conversations` / `GET /api/v1/conversations/{id}` / `DELETE /api/v1/conversations/{id}` — Inspect multi-turn sessions and timelines.
- `GET /api/v1/models` / `POST /api/v1/models/bert/reload` / `POST /api/v1/models/prompt-guard/probe` — Inspect and refresh model availability.
- `GET /api/v1/audit-logs` — Search and filter security audit logs.

### Datasets, Evaluation, Settings & Tools
- `GET /api/v1/datasets` / `POST /api/v1/datasets` / `POST /api/v1/datasets/upload` / `POST /api/v1/datasets/import-huggingface` / `GET /api/v1/datasets/{id}/samples`
- `GET /api/v1/evaluation/summary` / `POST /api/v1/evaluation/run`
- `GET /api/v1/settings` / `PUT /api/v1/settings/risk-thresholds` / `PUT /api/v1/settings/security-policy`
- `GET /api/v1/rules` / `PUT /api/v1/rules`
- `GET /api/v1/tools` / `POST /api/v1/tools/execute` / `POST /api/v1/tools/executions/{id}/approve`
