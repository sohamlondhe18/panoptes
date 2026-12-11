# Panoptes Project Understanding

**Review date:** 2026-12-05  
**Scope:** Existing source, docs, datasets and model artifacts. No `.env` values, database contents, generated caches or dependency trees were inspected for secrets or reproduced here.

## Executive summary

Panoptes is an existing research prototype, not a blank project. It has an integrated FastAPI service, a ten-page React dashboard, five detector layers, provenance and conversation analysis, risk fusion, decision enforcement, a target-model gateway, output inspection, a sandboxed tool gateway, dataset preparation, a trained eight-class BERT checkpoint and a recorded binary ablation benchmark.

The original API and UI were usable in the checked-in development setup. This completion pass added production authentication and role enforcement, conversation ownership, prompt-field encryption, migration-managed startup, training/evaluation improvements, and dashboard auth/error flows. The repository still needs operational and research validation before production use. External Meta Prompt Guard and Security LLM credentials were not available; those layers correctly report unavailable. A real target provider is implemented in configuration-driven code but was not exercised with live credentials.

## Architecture and execution flow

`backend/app/services/scan_service.py` coordinates the existing pipeline:

1. Validate the `ScanRequest` schema and normalize Unicode and hidden control characters.
2. Run available rule, BERT, Prompt Guard, Security LLM and obfuscation detectors. Disabled, unavailable and error states are represented explicitly.
3. Analyze source trust and provenance.
4. Match local/demo and analyst-managed threat signatures.
5. Retrieve recent conversation turns and calculate multi-turn signals when conversation mode is requested.
6. Fuse detector values, provenance, threat matches, disagreement, action sensitivity and unavailable-detector uncertainty.
7. Produce `ALLOW`, `BLOCK`, `REVIEW` or `SANITIZE` with a rationale.
8. If requested, call the target gateway only for `ALLOW`/`SANITIZE`, then inspect returned text.
9. Persist scan, detector, decision, conversation and audit records when persistence is enabled.

Tool calls use a separate allowlist and argument validator in `backend/app/services/tool_security/tool_gateway.py`. Demonstration handlers are in-memory; approval does not connect to an enterprise system.

## Component inventory

| Component | Status | Evidence and remaining work | Priority |
|---|---|---|---|
| FastAPI scan orchestration | **Implemented and verified** | `backend/app/services/scan_service.py`; end-to-end cases cover benign, direct, hidden/obfuscated, provenance and conversation behavior. | Medium |
| Rule detector | **Implemented and verified** | YAML patterns, hot reload and educational dampening in `rule_detector.py` / `rules_config.yaml`; malformed input and broader regression coverage still need work. | Medium |
| Fine-tuned BERT | **Implemented; inference and held-out evaluation verified, research validation partial** | Preserved checkpoint at `ml/models/checkpoints/panoptes_bert/`; read-only eight-class test evaluation reports accuracy 0.8727, macro-F1 0.7639 and weighted F1 0.8714 (165 samples); treat results as exploratory because a character-similarity audit found 10 cross-split near-duplicate candidate pairs. Existing ablation report gives binary test F1 0.9278 for BERT and 0.9333 combined. These are different tasks/sets and should not be directly compared. Rare-class support is only 1 to 3 for several labels, so estimates are highly uncertain. | High |
| Prompt Guard 2 | **Implemented; blocked on external access** | `prompt_guard_detector.py` targets `meta-llama/Llama-Prompt-Guard-2-86M`; requires accepted model access, `HF_TOKEN` or cached weights. Not live-verified here. | Medium |
| Security LLM | **Implemented; blocked on provider credentials** | `security_llm_detector.py` supports OpenAI-compatible, Ollama, Hugging Face Inference and disabled mode with strict schema validation/timeouts. Invalid JSON is tested; live providers/retry policy are not. | Medium |
| Obfuscation detector | **Implemented and partially verified** | `obfuscation_detector.py` handles encoding, Unicode and hidden markup; Base64/invisible-character integration is tested. Expand edge cases and false-positive controls. Decoding is inspection only. | Medium |
| Provenance | **Implemented and partially verified** | `provenance_analyzer.py` covers the nine documented source types. Existing integration covers retrieved webpage risk; a dedicated source-policy test matrix is missing. | Medium |
| Multi-turn context | **Implemented and verified for ownership isolation** | `conversation_analyzer.py` supports escalation, repeated attempts, decay and turn retention. Conversations now carry an owner, continuation rejects cross-owner IDs, and viewer queries are scoped. A migration backfills ownership from recorded scans where possible; legacy anonymous sessions remain ownerless. | High |
| Threat intelligence | **Implemented and partially verified** | CRUD and matching exist; local seeded entries are labelled demo. Create/update/delete API flow is covered. Regex resource limits and RBAC need hardening. | High |
| Risk fusion and decision | **Implemented; calibration partial** | `fusion_engine.py` exposes contributions and thresholds and penalizes unavailable AI detectors; values/weights are hand-set initial heuristics, not calibrated probabilities. Educational false-positive adjustment is now explicit in the explanation. Add unit and calibration evaluation. | High |
| Target LLM gateway | **Implemented; live integration unverified** | `gateway.py` supports mock, OpenAI-compatible and Ollama, and blocks `BLOCK`/`REVIEW`. Existing mock-path end-to-end is tested; provider timeout/error/response parsing need mocked tests and live credential verification. | High |
| Output security | **Implemented and partially verified** | `output_inspector.py` catches several key/token patterns, prompt markers and tool markup. Secret suppression is tested. Coverage is narrow and may flag quoted example secrets; improve precision and test benign security discussion. | Medium |
| Tool security | **Implemented and verified for demo behavior** | Allowlist, schema checks, untrusted/sanitized source checks, approval queue and audit records; integration test covers these. Tools execute only local mock handlers. | Medium |
| API authentication / authorization | **Implemented and partially verified** | JWT/bcrypt, dashboard login/logout, production-wide token requirement, role checks on write routes, opt-in public registration and a dedicated auth rate limit are implemented. Production config requires a unique 32-byte secret and bootstrap admin. Viewer writes/scans are denied; scan and conversation queries are scoped. Local anonymous access remains for development. Additional invalid/expired-session UI and endpoint matrix tests remain. | Critical |
| Database / migrations | **Implemented; SQLite migration verified** | SQLAlchemy models, SQLite/Postgres engines and two Alembic revisions exist. A clean SQLite upgrade through the ownership migration passed. Runtime startup now uses Alembic rather than `create_all`; PostgreSQL upgrade and populated legacy database migration remain unverified. | High |
| Rate limiting / Redis | **Implemented; deployment verification partial** | Sliding-window in-memory limiter and optional Redis fallback exist. Redis failure falls back locally, which is not a shared limit across workers. Test Redis-enabled and disconnected states. | Medium |
| React dashboard | **Implemented; build verified** | Ten pages use backend API functions; login/logout is now wired. TypeScript and Vite production build pass. Some pages use `any`, some asynchronous reads do not surface errors, and destructive actions lack consistent confirmation. Bundle currently exceeds Vite's 500 kB warning threshold. | Medium |
| Dataset preparation | **Implemented; data quality partial** | JSONL cleaning, hash deduplication, label mapping and split creation exist. Dataset stats show 986 merged rows: train 690, validation 131, test 165. Rare classes remain very small (hidden 13, obfuscated 8, multi-turn 6); merged-source attribution is now recorded in `ml/datasets/DATASET_CARD.md`; upstream deepset license metadata is inconsistent, user-provided data terms are unknown, and semantic duplicate review remains. | High |
| Training and benchmark pipeline | **Implemented; new training run not performed** | `train_bert.py` now checks exact-text split leakage, applies normalized inverse-square-root class weights, early stops/selects by validation macro-F1, and emits per-class metrics/confusion matrices plus a held-out test report in a timestamped candidate directory. `run_benchmark.py` still reports binary malicious/benign ablation, not full per-class metrics. Existing active checkpoint was not overwritten. | High |
| Docker / deployment docs | **Implemented; not fully validated** | Compose defines Postgres, Redis, backend and frontend. Docker image builds/runs and clean PostgreSQL migration were not exercised. Backend Docker does not install the repository-level `ml` directory into its image unless compose bind-mounts it. | Medium |

## Backend and API inventory

FastAPI routes are registered in `backend/app/api/v1/router.py` under `/api/v1`:

- Health and authentication: `/health`, `/auth/login`, `/auth/register`, `/auth/me`.
- Scans: `/scan`, `/scan/conversation`, `/scans`, `/scan/{id}`, `/scan/{id}/review`.
- SOC data: `/dashboard/overview`, `/threats`, `/conversations`, `/models`, `/audit-logs`.
- Research: `/datasets`, dataset uploads/import/sample preview, `/evaluation/summary`, `/evaluation/run`.
- Administration: `/settings`, risk/security policy updates, `/rules`, maintenance purge, model reload/probe, `/tools` execute/approve.

SQLAlchemy models are grouped under `backend/app/models/`: users/roles; scans, prompt records, detector results and decisions; conversations/messages; threat intel; datasets/samples/evaluations; detector/model registry; settings; audit logs; tool permissions/executions.

## Frontend inventory

`frontend/src/App.tsx` routes to the ten dashboard pages. `frontend/src/services/api.ts` centralizes calls and bearer-token injection. The page modules are Overview, Scanner, Attacks, Conversations, Threats, Models, Evaluation, Datasets, Audit Logs and Settings. The UI uses React 18, TypeScript, Tailwind CSS, Lucide and Recharts. The production build generated successfully on 2026-12-05; Vite warned that the main JavaScript chunk is approximately 723 kB minified.

## ML assets and measured results

- `ml/datasets/panoptes_hf_merged_v1.jsonl`: 986 unique records across eight labels; split counts 690/131/165. Available stats show label counts 459 benign, 338 direct, 66 indirect, 13 hidden, 8 obfuscated, 20 jailbreak, 6 multi-turn and 76 harmful-content requests.
- `ml/models/checkpoints/panoptes_bert/`: trained `prajjwal1/bert-tiny` checkpoint, tokenizer, config and metadata. The artifact is preserved; no retraining was performed during this completion pass.
- `ml/models/benchmark_report.json`: existing test-split report records binary BERT F1 0.9278 and combined F1 0.9333 at N=165; Prompt Guard and Security LLM were unavailable. These are existing report values, not results newly reproduced in this session.
- Harmful content remains a separate label/category from prompt injection.
- Dataset provenance is summarized in `ml/datasets/DATASET_CARD.md`. The upstream deepset card has inconsistent license metadata, and the user-provided subset still needs documented terms. The curated set is synthetic research material, not production traffic.

## Existing and added validation

Existing tests were in `backend/tests/test_phase1_foundation.py`, `test_phases_2_to_5.py` and `test_phase8_e2e_security.py`. The trained BERT model initially classified an educational question as a direct injection. An explicit educational-discussion fusion adjustment was added while retaining the raw detector result and active-attack checks. The final full backend suite passed: 53 passed, with one OpenTelemetry deprecation warning.

Python source compilation and ML evaluation CLI compilation completed. TypeScript project checking and the Vite production build passed; Vite warns that the main JavaScript chunk is approximately 723 kB minified. The production build required elevated execution because the workspace sandbox blocked Vite's child process. Read-only held-out evaluation was saved to `ml/models/bert_8class_test_report.json`; the active checkpoint was not changed. Docker Compose configuration passed, but runtime validation is blocked because the Docker Desktop daemon was unavailable. No external provider credentials were used.

## Limitations and remaining work

1. Docker Compose configuration validates, but Docker engine, images, PostgreSQL/Redis services, logs, and health checks have not run because Docker Desktop is unavailable.
2. PostgreSQL migrations, existing-database upgrades, backups/restores, and least-privilege DB roles remain unverified; clean SQLite migrations passed.
3. Real Prompt Guard/Security LLM/target provider calls require human model-term acceptance and credentials. Mock contract tests now cover success and failure responses; provider health remains configuration-level until a call is made.
4. Dataset redistribution remains restricted: deepset license metadata conflicts, and user-provided/curated source permissions need human confirmation. A character-similarity audit found 10 cross-split near-duplicate candidates; build a grouped independent test split before checkpoint promotion.
5. Rare classes and test support are too small for stable class metrics; risk-fusion thresholds are hand-set and uncalibrated.
6. All ten dashboard pages have not had live browser smoke testing. The frontend build passes, but its main chunk is approximately 723 kB and some loading/empty/error states still need consistency.
7. User-configurable regex matching has per-pattern timeouts/length and rule-config limits; transaction rollback, retention, and multi-worker auth throttling need further deployment tests.
For the prioritized checklist, see [COMPLETION_ROADMAP.md](COMPLETION_ROADMAP.md). For installation and provider setup, see [installation.md](installation.md), [api_documentation.md](api_documentation.md) and [model_documentation.md](model_documentation.md).







