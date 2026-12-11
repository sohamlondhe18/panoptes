# Final Integration Test Report

**Validation date:** 2026-12-05  
**Overall:** Local code/API tests PASS. Docker, PostgreSQL runtime, live providers, and real browser smoke tests are BLOCKED or not run. No live credentials were supplied or used.

## Commands and results

| Command / check | Result |
|---|---|
| `Set-Location backend; .\.venv\Scripts\pytest.exe tests -q -p no:cacheprovider` | **PASS � 53 passed, 1 warning** in 47.46s, including bounded regex length, timeout and detector unknown-result tests. Warning: installed FastAPI telemetry imports deprecated OpenTelemetry logs module. |
| `Set-Location frontend; npm.cmd run build` (final rerun) | **PASS**: TypeScript and Vite production build; JS chunk 723.26 kB (205.16 kB gzip), above the 500 kB warning. No frontend source changed during this continuation; Dockerfile now uses `npm ci`. |
| `docker compose config --quiet` | **PASS**: Compose syntax/interpolation validated without printing resolved env values. |
| Grouped split reproduction | **PASS (data integrity only)**: 986 source rows unchanged; two runs produced identical local grouped output (SHA-256 `2e5d929ace03e214e1b041d7efb67732f6ec15699f38fa793793035a97d539c1`); 965 groups, zero cross-split group overlap. Rights/semantic independence remain unresolved. |
| Local API/frontend HTTP smoke | **PASS (limited)**: isolated SQLite health endpoint returned healthy/200; Vite `/login` returned 200. This does not verify browser rendering or page interactions. |
| `docker info` | **BLOCKED**: cannot open `npipe:////./pipe/dockerDesktopLinuxEngine`. |
| `docker compose up --build` | **BLOCKED** by missing Docker Desktop engine; no images/containers were started. |
| `docker compose logs backend` | **BLOCKED** because no backend container exists. |
| Clean SQLite Alembic migration | Previously **PASS** through both repository revisions; PostgreSQL was not available. |
| Read-only eight-class checkpoint evaluation | Previously run on 165 rows; accuracy 0.8727, macro-F1 0.7639, weighted-F1 0.8714. It is exploratory: the separate data audit found 10 cross-split lexical near-duplicate candidates, and several labels have 1�3 test rows. |

## Provider contract tests (mocked only)

`backend/tests/test_provider_contracts.py` verifies:

- Security LLM success and structured response mapping for OpenAI-compatible and Hugging Face router URLs.
- Missing Security LLM credentials return unavailable/unknown; mocked HTTP 401, 429, 503, connect failure, timeout, invalid JSON, and missing schema fields return error/unknown.
- Prompt Guard unavailable returns no fabricated benign score; mocked model logits map to a malicious result.
- Target BLOCK and REVIEW never construct an HTTP client; ALLOW forwards a properly wrapped untrusted prompt; mock mode remains operational.
- Target provider timeout, HTTP 401/429/503, and missing API key return no target response.
- `test_target_response_passes_through_output_security` verifies a returned secret-like string is suppressed before the API response.

These tests do not establish that a live endpoint, token, model ID, price plan, or provider-side schema is valid. No requests to Meta/Hugging Face inference providers, OpenAI-compatible services, Ollama, or other external model services were sent.

## End-to-end security behavior covered

The backend suite covers representative benign and educational requests; direct and educational-prefaced injection; hidden and obfuscated payloads; indirect webpage injection/sanitization; harmful-content classification; multi-turn escalation/ownership; unavailable detectors and fusion uncertainty; detector disagreement/fusion behavior; target BLOCK gating and mock ALLOW path; target failure; output-secret suppression; and unauthorized tool blocking/approval behavior. Tests use mock or local detector paths; there was no real target LLM invocation.

## Configuration/security checks added

- Production settings now reject SQLite, debug mode, wildcard CORS, bootstrap passwords shorter than 12 characters, and public registration.
- Access-token lifetime is bounded to 5�1,440 minutes by configuration validation.
- Target OpenAI-compatible missing-key validation occurs before HTTP client construction.
- Hugging Face Security LLM calls use the configured OpenAI-compatible base URL plus `/chat/completions` and can use `HF_TOKEN` when `SECURITY_LLM_API_KEY` is empty.
- Docker build contexts exclude env files and local data; Compose health checks, restart policies, loopback port binds, and non-root image users were added. These are static/config checks only; no container runtime claim.

## Not verified / blocked

1. PostgreSQL migration from empty and populated databases, transaction rollback, pool behavior, restart persistence, backups/restores, least-privilege DB role.
2. Docker image builds, Compose startup/health/logs/networking and PostgreSQL/Redis services.
3. All-ten-page browser smoke test, loading/empty/error/filter/button behaviors, browser console.
4. Real Prompt Guard terms acceptance/token/model cache; live Security LLM and target credentials/endpoints.
5. Dataset distribution rights: deepset card metadata conflicts; user-provided and curated data permissions are unrecorded. Do not redistribute while unresolved.
6. Independent grouped evaluation: no exact hash overlap, but near-duplicate candidates cross splits; checkpoint metrics are not a clean independent generalization claim.

## Failure evidence and next rerun

Docker's exact error was: `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine ... The system cannot find the file specified.` Start Docker Desktop with Linux containers and repeat the commands in `docs/DOCKER_DEPLOYMENT_VALIDATION.md`. Resolve dataset rights and provider setup using the human decisions in `docs/FINAL_VALIDATION_PLAN.md` before attempting the blocked real-data/provider checks.



