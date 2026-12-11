# Panoptes Completion Roadmap



Statuses: `[x]` implemented and verified; `[~]` implemented but still needs verification or refinement; `[ ]` remaining. This roadmap reflects the current repository, not a claim of production readiness.



## Critical: identity and data isolation



- [x] Add dashboard login/logout and bearer-token API support.

- [x] Enforce JWT for production API routes while retaining explicit local development mode.

- [x] Enforce administrator and analyst roles on high-impact write operations.

- [x] Require production JWT secret and bootstrap administrator environment values.

- [x] Cover production token enforcement, viewer write denial, and conversation owner isolation; broader invalid-token and expired-session UI coverage remains.

- [x] Scope conversation records and multi-turn context to an authenticated owner; add and validate a SQLite migration.

- [x] Disable public registration by default; make opt-in configurable and apply a dedicated per-IP auth request limit.

- [x] Reconcile runtime startup with Alembic; test setup creates its schema explicitly.



## High: research validity and decision quality



- [x] Preserve the existing trained BERT checkpoint and its metadata.

- [x] Fix the observed educational-query false positive with an explicit, auditable contextual fusion adjustment.

- [x] Add regression coverage for educational questions and educational-prefaced active attacks.

- [x] Backend suite covers fusion/provenance/security and deterministic provider success/failure contracts; live endpoints remain credential-blocked.

- [x] Extend BERT training reports with per-class metrics, confusion matrix and class distributions; loss history is retained by epoch.

- [x] Select/save the best checkpoint by validation macro-F1 and evaluate test data only after selection.

- [x] Add normalized inverse-square-root imbalance weighting and do not promote the preserved checkpoint. Calibration remains outstanding; a reproducible group-disjoint split now exists, but rights and independent generalization remain unresolved.

- [ ] Extend ablation metrics to separate harmful-content policy results and report per-category performance.

- [~] Generate a reproducible seed-2026 grouped split for exact hashes and >=0.90 lexical-near-duplicate links; groups are disjoint, but rights, semantic/source-family independence, and rare-class support remain unresolved (`docs/GROUPED_DATASET_SPLIT_REPORT.md`).

- [ ] Improve rare hidden, obfuscated and multi-turn examples using rights-cleared sources; audit semantic duplicates and split leakage.

- [x] Document exact risk fusion formula, heuristic weights and limitations; calibration remains outstanding.



## High: external model and gateway reliability



- [x] Keep Prompt Guard, Security LLM and target LLM provider settings configurable.

- [x] Retain mock target mode and block forwarding for `BLOCK`/`REVIEW` outcomes.

- [x] Report missing gated model/API credentials as unavailable rather than fabricating results.

- [x] Add mocked provider success, timeout, HTTP/auth/rate-limit, connection, schema, Prompt Guard mapping, and target-gating tests; provider integration coverage remains partial.

- [~] Setup instructions and mock unavailable/inference tests are complete; live Prompt Guard probe requires human model access acceptance and token.

- [ ] Verify Security LLM against at least one configured provider.

- [ ] Verify target gateway against OpenAI-compatible and Ollama endpoints, including failure paths.

- [x] Provider retry policy is explicitly zero retries to avoid duplicate paid/non-idempotent requests; keep tool/action authorization separate from model output.

- [ ] Add provider health reporting without leaking secret values.



## Medium: backend and data operations



- [x] Keep the local SQLite path and PostgreSQL URL support.

- [x] Keep optional Redis-backed rate limiting with in-memory fallback.

- [x] Preserve audit logging, threat CRUD, dataset import and evaluation APIs.

- [~] Clean SQLite migration passes; PostgreSQL clean/upgrade migration awaits Docker or a PostgreSQL service.

- [~] Compose enables Redis and general limiter supports fallback; runtime Redis/multi-worker behavior is not verified and auth-specific limit is per-process.

- [x] Bound analyst-authored regex length and per-match execution time; cap rule count and YAML config size, with timeout/unknown behavior covered by tests.

- [ ] Add transaction rollback tests and avoid leaving partially persisted evaluation runs on errors.

- [ ] Verify retention purge behavior and document raw-prompt retention/encryption limitations.

- [x] Add source-by-source provenance/license status and dataset quality report; reuse decisions remain UNVERIFIED for several sources.



## Medium: frontend and deployment



- [x] Keep the ten existing dashboard pages and connect them through the shared API service.

- [x] Add a login flow and sign-out handling.

- [x] Pass TypeScript checking and Vite production build.

- [x] Re-run frontend production build after UI changes; it passes with a roughly 723 kB main chunk warning. Bundle splitting remains.

- [~] Add request error handling to key pages; consistent loading/empty states and replacing `any` remain.

- [x] Add confirmations for dataset/threat deletion and conversation deletion; role-specific UI affordances remain.

- [~] Local API health and frontend `/login` HTTP smoke checks pass; all ten pages and interactive states still need browser automation.

- [~] Compose config validates; health checks, loopback ports, restart policies, read-only model mount and browser API URL documented. Runtime remains BLOCKED by unavailable Docker daemon.

- [x] Add Docker ignore files for secrets/local artifacts and handover/deployment instructions; production image/runtime verification remains BLOCKED.



## Final validation gates



- [x] Full backend suite after final backend changes: 53 passed, one OpenTelemetry deprecation warning.



- [x] TypeScript check completed.

- [x] Frontend production build completed; note chunk-size warning.



- [x] Run access-control, owner-isolation, fusion/provenance, encryption, educational false-positive, active-attack and gateway-failure scenarios in the full suite.

- [x] Run read-only held-out eight-class evaluation from the preserved checkpoint; report saved at `ml/models/bert_8class_test_report.json`.

- [~] Mock provider tests pass; live integrations require model terms acceptance, credentials, and live service validation. No live calls were made.

- [x] Complete `FINAL_COMPLETION_REPORT.md`.













