# Railway Deployment

Panoptes is configured for Railway as three services in one project:

1. `Postgres`, created from Railway's PostgreSQL database option.
2. `backend`, from this repository's `/backend` root directory.
3. `frontend`, from this repository's `/frontend` root directory.

The supported Railway Infrastructure as Code configuration is in `.railway/railway.ts`. The backend and frontend use their Dockerfiles. The frontend serves the compiled React app and proxies `/api` over Railway's private network to the backend. Only the frontend needs a public domain.

## Configuration

The IaC configuration sets the app to production, provisions PostgreSQL, creates a unique JWT secret, generates an initial admin password, and disables provider integrations until credentials and terms are configured. `PANOPTES_ADMIN_EMAIL` is required by the configuration and is read from the local shell; it is not committed.

The generated administrator is `admin`. Its generated password is unsealed so you can retrieve it from the Railway Variables page after apply. Store it in a password manager and change it after first login. The JWT signing key is sealed.

Keep provider tokens and encryption keys in Railway backend variables, never in frontend variables or the repository. To enable prompt encryption, set `STORE_RAW_PROMPT_ENCRYPTED=true` and supply a valid Fernet key as `PROMPT_ENCRYPTION_KEY`.

## Deployment and verification

1. From the repository root, install the Railway IaC SDK with `npm install`.
2. Set `PANOPTES_ADMIN_EMAIL` in the shell, then run `railway login`. Create a new Railway project with `railway init --name Panoptes`, or link an existing project with `railway link`.
3. Run `railway config plan` and review the resources and variables. Apply with `railway config apply` only after confirming the plan provisions the intended PostgreSQL, backend, and frontend services.
4. Generate a public domain for `frontend` in Railway. Open the site, log in as `admin` using the generated password from the Railway Variables page, and confirm the dashboard health endpoint reports PostgreSQL connected.
5. Configure database backups/retention and review Railway logs before inviting users. The repository's production readiness report still lists security, backup, data-rights, and validation work that this hosting setup does not resolve.

Do not deploy the local `docker-compose.yml` as a single Railway service. Its loopback ports, development credentials, and local service assumptions are for evaluation on one machine.
