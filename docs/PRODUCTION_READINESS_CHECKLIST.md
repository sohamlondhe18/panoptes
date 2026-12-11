# Production Readiness Checklist

**Overall: NOT READY.** Core safeguards exist, but production deployment, data rights, provider credentials, and browser smoke testing remain unverified. Statuses reflect this checkout and this validation session.

## Identity and API security

| Control | Status | Evidence / remaining action |
|---|---|---|
| Password hashing | PASS (code/test) | bcrypt password hashing and verification; development seed credentials must never be reused. |
| JWT signature/expiry | PASS (code/test) | Signed JWT with configured expiry (5–1,440 minutes accepted); production requires a unique secret of at least 32 bytes. Set a shorter production expiry if the deployment policy requires it. |
| Authentication enforcement | PASS (code/test) | Production API guard requires a valid active-user JWT; health and login remain public. |
| Authorization / data isolation | PARTIAL | High-impact routes check analyst/admin roles; viewer writes/scans denied; scan and conversation data are scoped. Continue endpoint-by-endpoint matrix, expiry, and account lifecycle tests. |
| Registration | PASS (code/test) | Public signup defaults off and production config rejects enabling it. |
| Login/signup throttling | PARTIAL | Additional 10/min per-process auth limit plus general optional Redis limiter. Auth-specific limit is not shared across workers; enforce at trusted proxy/gateway for multi-worker deployment. |
| CORS | PASS (config policy) | Production config rejects wildcard origins. Set exact dashboard origins, HTTPS, and validate preflight against the deployed proxy. |
| Error handling | PARTIAL | FastAPI global unexpected-error response is generic; provider paths report unknown/error. Inspect production logs and ensure reverse proxy does not expose debug traces. |
| Input validation | PARTIAL | Pydantic validates scan/auth inputs; analyst regexes have a 25 ms default per-match timeout, 512-character limit, and bounded rule count/config size, with timeout reported as unknown. These are defense-in-depth limits, not a formal guarantee against all regex performance issues. |
| SQL injection | PASS (implementation review) | SQLAlchemy ORM/query parameters used in reviewed API paths; continue review if raw SQL is introduced. |
| Audit logging | PARTIAL | Scan decisions, auth events, reviews, and changes are logged. Verify retention, access control, alerting, and redaction in deployed log storage. |
| Secrets in source/build | PASS (static review) | `.env` ignored by Git; Docker build contexts exclude environment files, databases, caches, and logs. Provider keys are backend-only and masked in Models response. Recheck with repository's Git binary/CI secret scanner. |

## Database and operations

- [ ] Production PostgreSQL migration and existing-database upgrade tested; only clean SQLite migration was verified.
- [ ] Create a least-privilege application DB role. Current local Compose uses its configured Postgres user as the application role and a development fallback password.
- [ ] Decide managed database/TLS/networking and backup/restore retention; perform a restore drill.
- [ ] Set pool sizes/timeouts for expected workload; SQLAlchemy currently uses default QueuePool sizing with `pool_pre_ping`.
- [ ] Keep database ports private; current Compose binds development ports to loopback.
- [x] Runtime startup invokes Alembic before Uvicorn in the backend container.
- [ ] Test transactions/rollback under PostgreSQL and persistence after container restart.

## Prompt retention and encryption

- [x] Optional Fernet encryption validates key syntax at configuration load and encrypts retained raw prompt/message fields.
- [ ] Configure key in a secret manager; create restricted backup and recovery procedure; test key restore.
- [ ] Define rotation migration: current implementation has no automated re-encryption/rotation command.
- [ ] Decide whether normalized prompt text and detector evidence may remain plaintext; encryption is not full database encryption.
- [ ] Verify retention purge and backups obey the same retention/deletion policy.

## Container and network security

- [x] Backend/frontend Docker images run as non-root users; build contexts exclude secrets; frontend dependency install uses lockfile `npm ci`.
- [x] Compose publishes ports only on loopback and defines service health checks/restart policies.
- [ ] Docker daemon is unavailable, so image builds, health checks, PostgreSQL/Redis migration startup, logs, persistence, and service communication are not run-tested. Local isolated SQLite startup/health and frontend HTTP route returned healthy/200.
- [ ] Replace local development database credentials for any non-local deployment and inject secrets through a secret manager.
- [ ] Pin image versions/digests, scan images/dependencies, add resource limits, and decide proxy/TLS termination before deployment.
- [ ] Redis has no authentication in the Compose network; isolate it to a private network and configure managed Redis auth/TLS if deployed externally.

## Models and research data

- [ ] Real Prompt Guard, Security LLM, and Target LLM calls require human credentials/terms and are not tested live.
- [x] Mock tests cover provider success and failure response contracts, HTTP statuses, timeouts, malformed output, Prompt Guard score mapping, and target decision gating.
- [ ] Existing target/security provider health status indicates configuration, not live reachability.
- [ ] Resolve license/provenance of each dataset source before external release; current merged file is restricted from redistribution pending confirmation.
- [~] Reproducible exact/lexical grouped split exists with zero group overlap; it is not proven semantically/source-family independent. Fresh training/evaluation is blocked by unresolved data rights and rare-class support.
- [ ] Rare labels have only 1–3 test examples; add authorized data and evaluate per class.

## Required approvals/evidence before production

1. A human confirms organization rights/terms for all dataset sources and approves any model/data redistribution.
2. A human accepts Prompt Guard's current Hugging Face access/license terms and selects providers, credentials, and data-retention terms.
3. Docker/PostgreSQL deployment passes with healthy services, migration evidence, API/UI smoke test, and persistence/restore checks.
4. Security owners approve CORS/proxy/TLS, JWT/secret rotation, DB role, backups, rate limits, prompt retention, and encryption-key lifecycle.
5. A fresh grouped and adequately sized evaluation set supports the intended detection claims and risk thresholds.
