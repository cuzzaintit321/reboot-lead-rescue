# Security Policy

## Supported Versions

Security fixes are applied to the active `main` branch of `reboot-lead-rescue`.

## Reporting a Vulnerability

Please **do not** open public GitHub issues with exploit payloads, credentials, or sensitive reproduction details.

To report a security vulnerability privately:
- Contact the repository maintainer via [jasonpauledwards.com](https://jasonpauledwards.com/) or use GitHub's private vulnerability reporting on `cuzzaintit321/reboot-lead-rescue` if enabled.
- Include the affected endpoint/component, impact, and minimal reproduction steps.

## Security Controls in This Codebase

### 1. Fail-Closed Production Configuration
- `APP_ENV` defaults to `production`. Startup refuses missing, short (`< 32` chars), low-entropy, or placeholder `APP_SECRET` values, as well as placeholder `ADMIN_PASSWORD` strings.
- `SMS_MODE=live` fails closed unless `APP_SECRET` is strong, `COOKIE_SECURE=true`, `REQUIRE_TWILIO_SIGNATURE=true`, `PUBLIC_BASE_URL` is a clean `https://` origin, and Twilio credentials/E.164 sender number are valid.
- Wildcard `CORS_ORIGINS=*` is rejected at startup; by default no CORS middleware is enabled (strict same-origin).

### 2. Authentication, Sessions & CSRF
- Passwords are stored using PBKDF2-SHA256 (`310,000` iterations, 16-byte random salt) and verified in constant time (including a dummy PBKDF2 verification on unknown emails).
- Failed login attempts are throttled per `(client_ip, email)` via a bounded in-memory sliding window (`HTTP 429` after 10 failures in 5 minutes).
- Session cookies use Starlette `SessionMiddleware` with `HttpOnly`, `SameSite=Lax`, configurable `Secure` (required `true` in `live` mode), and bounded `SESSION_MAX_AGE`.
- Session fixation is prevented by clearing session state on `/login`.
- Every authenticated state-changing POST route validates a session-bound CSRF token with `hmac.compare_digest`.

### 3. Injection, XSS & Outbound HTTP Safety
- All database access uses SQLAlchemy ORM parameterized queries; SQLite enables `PRAGMA foreign_keys=ON` and `WAL` mode.
- Jinja2 HTML autoescaping is active across all templates, `settings.review_url` validates strict `https://` origins without embedded credentials, and CSP enforces `script-src 'none'`.
- Outbound Twilio HTTP calls use `httpx.Client` with explicit connect/read timeouts, `follow_redirects=False`, validated `AC[0-9a-fA-F]{32}` account SIDs, and sanitized error logging (no secrets or credentials logged).

### 4. Webhook Integrity, Consent & Tenant Isolation
- Twilio webhooks are disabled (`403`) when `SMS_MODE=demo`, and strictly validate `X-Twilio-Signature` (HMAC-SHA1 over exact `PUBLIC_BASE_URL` + path/query + sorted parameters) in `live` mode.
- Inbound `CallSid` / `MessageSid` events are deduplicated via unique `events.provider_sid` constraints using savepoints.
- Outbound SMS requires documented `sms_consent=True` and `opted_out=False`. Inbound `STOP` keywords immediately revoke consent and block admin re-consent until the recipient sends `START`.
- Every dashboard query and lead lookup filters strictly by `business_id`.

### 5. Container & Deployment Hardening
- Container runs as unprivileged UID `10001` (`app`), with read-only application code, `HEALTHCHECK`, and minimal `.dockerignore`.
- Compose config enables `init: true`, `no-new-privileges:true`, `cap_drop: [ALL]`, and `read_only: true` with `/tmp` tmpfs and `/app/data` persistence volume.
- Operators should still deploy behind TLS + a rate-limiting reverse proxy/WAF, use PostgreSQL with backups for production workloads, and keep port `8135` bound to loopback.
