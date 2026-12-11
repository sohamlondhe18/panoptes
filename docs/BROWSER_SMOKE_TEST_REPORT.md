# Dashboard Browser Smoke Test Report

**Status: PARTIAL / BLOCKED.** Local HTTP smoke checks passed for the frontend `/login` route (HTTP 200, app root present) and backend `/api/v1/health` (HTTP 200, healthy on an isolated SQLite database). The requested ten-page browser test was not executed: Docker Desktop's Linux engine is unavailable, and this environment has no Playwright, Selenium, or browser automation tool installed/exposed. No browser screenshots or page-level pass claims are made.

## Environment evidence

- `docker info` fails because `npipe:////./pipe/dockerDesktopLinuxEngine` does not exist.
- `frontend/package.json` contains no browser test script or Playwright/Cypress dependency; Python environment also has neither Playwright nor Selenium.
- Frontend production build previously passed, but compilation does not verify browser rendering, API connectivity, loading/empty/error states, forms, filters, authorization, navigation, or login/logout.
- Backend API tests include representative authorization, conversation ownership, and target forwarding assertions; these do not substitute for UI browser tests.
- A separate local smoke database was migrated with Alembic before startup; `/api/v1/health` reported healthy with SQLite connected. Vite served `/login`. These checks do not execute the React app in a browser or verify page-specific API behavior.

## Page results

All ten requested pages are **NOT RUN**: Overview, Live Scanner, Attack Analysis, Conversations, Threat Intelligence, Model Management, Evaluation, Dataset Management, Audit Logs, and Settings. The login/logout flow and cross-user conversation UI are also NOT RUN. Blocked target-forwarding and authentication behaviors are represented in backend tests, not browser evidence.

## Rerun after environment setup

1. Start Docker Desktop, run `docker compose up --build -d`, and confirm backend/PostgreSQL/Redis health using `docker compose ps` and logs. The handover guide has local non-Docker commands as well.
2. Install and configure Playwright with a supported browser in the development environment, or run the project’s approved browser runner.
3. Exercise each page's render, loading, empty, error, navigation, forms, buttons, filters, API calls, and analyst/viewer authorization states. Include login/logout, cross-owner conversation denial, and a request spy proving BLOCK/REVIEW never forwards.
4. Save screenshots or trace artifacts without credentials or prompt secrets and replace each NOT RUN entry with observed evidence.
