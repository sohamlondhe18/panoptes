# Installation Guide (Windows PowerShell)

## Prerequisites
- Python 3.11+ (tested on Python 3.14)
- Node.js 20+ (`npm.cmd` on Windows PowerShell when script execution policy restricts `.ps1`)
- Docker Desktop (optional, for PostgreSQL 16 + Redis 7)

## Local Setup

1. Backend environment:
```powershell
cd backend
Copy-Item .env.example .env
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

2. Frontend environment:
```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```

## Accounts and production configuration

The development database seeds `admin` / `PanoptesAdmin!2026` and `analyst` / `PanoptesAnalyst!2026` for local evaluation. Do not share a development instance using these credentials.

For deployment, set `APP_ENV=production`, `DEBUG=false`, a unique `JWT_SECRET_KEY` of at least 32 random bytes, exact HTTPS `CORS_ORIGINS`, a PostgreSQL `DATABASE_URL`, and `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, and a bootstrap password of at least 12 characters. Production settings reject SQLite, wildcard CORS, debug mode, weak JWT secrets, missing bootstrap credentials, and public registration. Production API routes require a JWT; write endpoints enforce the admin/analyst role matrix. Set `PUBLIC_REGISTRATION_ENABLED=false`. Run `alembic upgrade head` before startup; the Docker backend command runs migrations automatically. These checks validate configuration only; PostgreSQL migrations and backup/restore still need deployment validation.

To encrypt retained raw prompt and conversation-message fields at rest, set `STORE_RAW_PROMPT_ENCRYPTED=true` and add a generated Fernet key as `PROMPT_ENCRYPTION_KEY` (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`). Preserve that key in a secret manager and back it up securely: records written with an old key cannot be decrypted after key loss/rotation. Normalized prompt text and detector evidence remain stored for analysis, so this setting encrypts the raw text fields only and is not full-database encryption.

Meta Prompt Guard 2 requires Hugging Face access to `meta-llama/Llama-Prompt-Guard-2-86M` (accept the model terms and provide `HF_TOKEN`, or cache weights). Security LLM and target LLM integrations require a configured provider and credentials/endpoint in `backend/.env`. Without these, detectors report unavailable and the target gateway remains in mock mode.

Public self-registration is disabled by default. To permit read-only viewer accounts in a trusted development deployment, set PUBLIC_REGISTRATION_ENABLED=true; leave it false in production unless open signup is an intentional policy. Login and registration requests have a separate per-IP limit controlled by AUTH_RATE_LIMIT_REQUESTS_PER_MINUTE (default 10 per minute), in addition to the general API limiter. In-memory limits are per process; use Redis for shared multi-worker enforcement.

