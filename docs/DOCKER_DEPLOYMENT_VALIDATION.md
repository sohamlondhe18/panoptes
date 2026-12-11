# Docker Deployment Validation

**Status: PARTIAL / BLOCKED.** Compose configuration was parsed successfully, but runtime behavior is unverified because Docker Desktop's Linux daemon is not running.

## Commands and actual results

| Command | Result |
|---|---|
| `docker --version` | PASS: Docker 29.9.2 client. |
| `docker compose version` | PASS: Compose v5.6.0. |
| `docker info` | BLOCKED: cannot connect to `npipe:////./pipe/dockerDesktopLinuxEngine`; the pipe does not exist because the daemon is unavailable. |
| `docker compose config --quiet` | PASS: YAML and environment interpolation validate; resolved values were not printed. |
| `docker compose up --build` | BLOCKED: same Docker Desktop engine pipe failure; no image was built and no containers started. |
| `docker compose logs backend` | BLOCKED: logs cannot be read because no Compose containers can start. |

No Docker deployment, PostgreSQL migration, Redis connectivity, HTTP health, or browser smoke test is claimed as successful.

## Compose topology inspected

| Service | Image/build | Ports | Data / health / startup |
|---|---|---|---|
| `postgres` | `postgres:16-alpine` | `127.0.0.1:5432:5432` | Named `panoptes_pgdata`; `pg_isready` health check; backend waits for healthy state. |
| `redis` | `redis:7-alpine` | `127.0.0.1:6379:6379` | Named `panoptes_redisdata`; `redis-cli ping` health check; backend waits for healthy state and Compose enables Redis limiting. |
| `backend` | `backend/Dockerfile` | `127.0.0.1:8000:8000` | Receives `backend/.env` at runtime; DB/Redis hostnames use Compose service names; Alembic runs before Uvicorn; health check calls `/api/v1/health`; ML assets mounted read-only at `/ml`; restart policy `unless-stopped`; image runs as `panoptes` non-root user. |
| `frontend` | `frontend/Dockerfile` | `127.0.0.1:5173:5173` | Browser-side API URL is `http://localhost:8000/api/v1` (correct for a host browser); waits for backend health; HTTP health check; restart policy `unless-stopped`; image uses Node's non-root user. |

Both Docker build contexts now exclude `.env`, local DB files, dependency directories, caches and logs. Frontend uses `npm ci` with the checked-in lockfile. Compose no longer bind-mounts backend source or secrets into the container; only ML assets are mounted, read-only. All published service ports bind to loopback.

## Local-only configuration caveats

Compose currently has development fallbacks for PostgreSQL username/password and reads the backend app settings from ignored `backend/.env`. Those fallbacks are not production credentials. Use strong values supplied from an approved secret store and a least-privilege application database account before any non-local deployment. PostgreSQL and Redis ports are loopback-bound for local evaluation; place a TLS reverse proxy in front of the API/UI when remote access is needed. The Compose Postgres account is not yet separated into an administrative owner and a least-privilege runtime role.

## Rerun when Docker Desktop is available

From repository root, start Docker Desktop with Linux containers, then:

```powershell
docker info
docker compose config --quiet
docker compose up --build
docker compose ps
docker compose logs --tail=100 backend
Invoke-RestMethod http://localhost:8000/api/v1/health
Invoke-WebRequest http://localhost:5173
```

Expected HTTP evidence: health reports `database_connected: true` and dialect `postgresql`; browser can reach the dashboard and the API. Then test scan, login, target mock, and restart persistence. Do not run `docker compose down -v` against a volume containing data.
