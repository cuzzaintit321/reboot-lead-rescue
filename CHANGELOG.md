# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- `APP_ENV` runtime mode (`production` default, `development`, `test`) with fail-closed secret validation (`resolve_app_secret`) and placeholder rejection for `APP_SECRET` and `ADMIN_PASSWORD`.
- `SESSION_MAX_AGE` and allowlisted `CORS_ORIGINS` configuration (explicitly rejecting `*`).
- HTTP security headers middleware (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, and `Strict-Transport-Security` when `COOKIE_SECURE=true`).
- Bounded sliding-window failed-login rate limiting (`LoginThrottle`, `HTTP 429`) and constant-work PBKDF2 checks for unknown emails.
- SQLite `WAL` journal mode, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`, and automatic parent directory creation.
- FastAPI `lifespan` handler with graceful engine disposal on shutdown, plus `/health` database readiness probe (`SELECT 1`).
- Hardened `Dockerfile` (`HEALTHCHECK`, `PYTHONDONTWRITEBYTECODE=1`, `nologin` shell), `.dockerignore`, and `compose.yaml` (`required: false` optional `.env`, `read_only`, `cap_drop: ALL`, `no-new-privileges`, `init`).
- `pyproject.toml` pytest/ruff configuration and CI workflow linting (`ruff`, `bandit`, `compileall`, `docker compose config`).
- Project documentation (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`) and expanded security/regression test suite.

### Changed
- Replaced hardcoded `development-only-secret-not-for-production` `APP_SECRET` fallback with explicit fail-closed `APP_ENV` resolution.
- Enforced `COOKIE_SECURE=true`, valid `TWILIO_ACCOUNT_SID` format (`AC` + 32 hex), and strict `https://` `PUBLIC_BASE_URL` in `SMS_MODE=live`.
- Hardened `send_sms` / `post_twilio_sms` with explicit connect/read timeouts, `follow_redirects=False`, narrow exception handling, and credential-free logging.
- Hardened webhook parsing (`parse_twilio_form`), `CallSid` requirement, savepoint-backed idempotency (`record_provider_event_once`, `get_or_create_lead`), strict HTTPS `review_url` parsing, and duplicate business `twilio_number` conflict checks.

## [0.1.0] - 2026-11-09

### Added
- Initial Lead Rescue MVP with FastAPI, SQLAlchemy, Jinja2 dashboard, lead pipeline, documented SMS consent tracking, Twilio voice/SMS webhook signature verification, demo simulation actions, Dockerfile, Compose file, and GitHub Actions workflow.
