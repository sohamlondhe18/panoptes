# Railway Deployment

Panoptes is a monorepo. Deploy it to Railway as three services in one project:

1. `Postgres`, created from Railway's PostgreSQL database option.
2. `Backend`, connected to this repository with root directory `/backend`.
3. `Frontend`, connected to this repository with root directory `/frontend`.

The backend and frontend use their root-level Dockerfiles and Railway config files. The frontend serves the compiled React app and proxies `/api` over Railway's private network to the backend. Only the frontend needs a public domain.

## Backend variables

Set these on the `Backend` service. Use Railway's variable reference for the database URL and the frontend's generated public domain.

| Variable | Value |
|---|---|
| `APP_ENV` | `production` |
| `DEBUG` | `false` |
| `PORT` | `8000` |
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
| `JWT_SECRET_KEY` | Generate a unique random value with at least 32 bytes |
| `BOOTSTRAP_ADMIN_USERNAME` | Choose the first administrator username |
| `BOOTSTRAP_ADMIN_EMAIL` | Choose the first administrator email |
| `BOOTSTRAP_ADMIN_PASSWORD` | Choose a unique password of at least 12 characters |
| `CORS_ORIGINS` | `https://${{Frontend.RAILWAY_PUBLIC_DOMAIN}}` |
| `PUBLIC_REGISTRATION_ENABLED` | `false` |
| `BERT_ENABLED` | `false` for initial deployment; no trained checkpoint is included in this repository |
| `PROMPT_GUARD_ENABLED` | `false` until access terms and a Hugging Face token are configured |
| `SECURITY_LLM_ENABLED` | `false` until a provider and credentials are deliberately configured |
| `TARGET_LLM_PROVIDER` | `mock` |
| `REDIS_ENABLED` | `false` (optional for the initial single-instance deployment) |

Keep provider tokens and encryption keys in Railway service variables, never in frontend variables or the repository. To enable prompt encryption, set `STORE_RAW_PROMPT_ENCRYPTED=true` and supply a valid Fernet key as `PROMPT_ENCRYPTION_KEY`.

## Frontend variables

Set these on the `Frontend` service:

| Variable | Value |
|---|---|
| `PORT` | `8080` |
| `BACKEND_UPSTREAM` | `http://${{Backend.RAILWAY_PRIVATE_DOMAIN}}:${{Backend.PORT}}` |

The app uses the same-origin `/api/v1` path, so browser requests pass through Nginx to the backend over Railway's private network. Generate a public domain for the frontend after its first deployment. The CORS variable on the backend references that domain.

## Deployment and verification

1. Push this repository to a Git host accessible to Railway. Create a Railway project and add the PostgreSQL, Backend, and Frontend services.
2. Set the service root directories and variables above. Set the Backend health check path to `/api/v1/health`, and the Frontend health check path to `/login`. Generate the Frontend public domain, then confirm the `CORS_ORIGINS` reference resolves to its HTTPS origin.
3. Deploy Backend first, then Frontend. The backend container runs Alembic migrations at startup; inspect deployment logs and `/api/v1/health` before using the site.
4. Verify the frontend login page, log in with the bootstrap administrator, and check health reports PostgreSQL connected. Keep the generated administrator password in a password manager.
5. Configure database backups/retention and review Railway logs before inviting users. The repository's production readiness report still lists security, backup, data-rights, and validation work that this hosting setup does not resolve.

Do not deploy the local `docker-compose.yml` as a single Railway service. Its loopback ports, development credentials, and local service assumptions are for evaluation on one machine.
