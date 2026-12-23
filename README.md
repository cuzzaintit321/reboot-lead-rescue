# Reboot Syndicate — Lead Rescue

[![Regression tests](https://github.com/cuzzaintit321/reboot-lead-rescue/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/reboot-lead-rescue/actions/workflows/tests.yml)

![Lead Rescue — Turn Missed Calls Into Jobs](assets/lead-rescue-cover.jpg)

A runnable missed-call lead capture and review-request **MVP**. Includes a responsive multi-tenant dashboard, lead pipeline, conversation history, documented SMS consent tracking, Twilio inbound voice/SMS webhooks with signature validation, STOP/START opt-out handling, simulated demo SMS, and manual review-request sending.

**Scope note:** This is an MVP, not a complete billing or AI receptionist platform. Subscriptions, AI triage, automatic delayed reminders, multi-user team management per business, recording retrieval, and delivery-status callbacks are out of scope in the current release.

## Engineering overview

An event-driven lead capture workflow using authenticated webhooks, tenant-scoped records and server-rendered management screens. Simulated SMS, consent/opt-out handling and real Twilio delivery are explicitly separated; operator configuration and provider testing are required for live messaging.

**Source map**

- [`app`](app) — FastAPI application.
- [`compose.yaml`](compose.yaml) — Deployment configuration.
- [`docs`](docs) — Architecture and policies.
- [`tests`](tests) — Regression suite.

## Architecture

Lead Rescue is a single-service FastAPI application backed by SQLAlchemy (SQLite with WAL mode by default, or PostgreSQL for production) and server-rendered Jinja2 HTML templates with zero client-side JavaScript (`script-src 'none'`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the system diagram, data model, and webhook flows.

## Local run with Docker

```bash
cp .env.example .env
python3 -c 'import secrets; print(secrets.token_urlsafe(48))' # set as APP_SECRET in .env
# Set ADMIN_EMAIL and a unique ADMIN_PASSWORD (at least 12 characters) in .env.
# Keep SMS_MODE=demo and COOKIE_SECURE=false for local HTTP testing.
docker compose up -d --build
docker compose logs -f web
```

Open the UI via an SSH tunnel when running on a remote host:

```bash
ssh -L 8135:127.0.0.1:8135 <user>@<host>
```

Then visit `http://localhost:8135` and sign in with the `ADMIN_EMAIL` / `ADMIN_PASSWORD` configured in `.env`.

## Local run with Python (without Docker)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export APP_ENV=development
export ADMIN_EMAIL=owner@example.com
export ADMIN_PASSWORD='replace-with-your-unique-passphrase'
uvicorn app.main:app --reload --port 8135
```

- In `APP_ENV=production` (the default), startup **fails closed** if `APP_SECRET` is missing, shorter than 32 characters, low-entropy, or set to a predictable placeholder, or if `ADMIN_PASSWORD` uses a placeholder value.
- In `APP_ENV=development`, an unset `APP_SECRET` generates an ephemeral per-process session secret automatically (sessions reset on restart).
- Default SQLite database path is `data/lead_rescue.sqlite3` (created automatically with WAL mode and foreign keys enabled).

**Do not commit `.env` or a populated database.** Changing `ADMIN_PASSWORD` in `.env` only seeds the initial admin user if that email does not exist yet; it does **not** rotate an existing account's password.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `APP_ENV` | `production` | Runtime mode: `production`, `development`, or `test`. `production` enforces strict secret & cookie checks. |
| `APP_SECRET` | *(required in prod)* | Session signing key (32+ random characters). Fails closed in `production` if missing/weak. |
| `ADMIN_EMAIL` | *(optional)* | Initial business admin login email (seeded on startup if absent). |
| `ADMIN_PASSWORD` | *(optional)* | Initial admin password (12+ chars, non-placeholder; must be paired with `ADMIN_EMAIL`). |
| `BUSINESS_NAME` | `My Business` | Initial business name used when seeding the first account. |
| `DATABASE_URL` | `sqlite:///.../data/lead_rescue.sqlite3` | SQLAlchemy database URL (SQLite WAL or PostgreSQL via `psycopg`). |
| `PUBLIC_BASE_URL` | `http://localhost:8135` | Public base URL (`https://...` required when `SMS_MODE=live`). |
| `COOKIE_SECURE` | `true` in prod / `false` in dev | Marks session cookie `Secure` and emits HSTS. Must be `true` when `SMS_MODE=live`. |
| `SESSION_MAX_AGE` | `43200` | Signed session cookie lifetime in seconds (minimum `300`). |
| `CORS_ORIGINS` | *(empty)* | Optional comma-separated allowed origins (same-origin only when empty; `*` rejected). |
| `SMS_MODE` | `demo` | `demo` logs simulated SMS without network calls; `live` sends via Twilio REST API. |
| `TWILIO_ACCOUNT_SID` | *(empty)* | Twilio Account SID (`AC` + 32 hex chars; required in `live` mode). |
| `TWILIO_AUTH_TOKEN` | *(empty)* | Twilio Auth Token used for API auth and `X-Twilio-Signature` HMAC verification. |
| `TWILIO_PHONE_NUMBER` | *(empty)* | Verified E.164 Twilio sender number (required in `live` mode). |
| `REQUIRE_TWILIO_SIGNATURE` | `true` | Must remain `true` when `SMS_MODE=live`. |

## Demo workflow

1. Sign in and open **Settings** (`/settings`) to set your business name and a Google review URL (`https://...`).
2. On **Overview** (`/`), simulate a missed call from `+13215550123`.
3. Open the lead detail page and record affirmative SMS consent (`>= 12` character source/timestamp note).
4. Optionally enable missed-call auto-reply in **Settings**.
5. Simulate another call or send a manual reply/review request — outbound messages are logged as `demo-only` and never sent externally.
6. Simulate an inbound `STOP` reply to verify outbound controls lock until the customer texts `START`.

## Real Twilio mode — deployment checklist

Live mode is fail-closed at startup. Before setting `SMS_MODE=live`:

- Confirm an SMS-capable Twilio number, A2P 10DLC approval, and lawful messaging consent workflows. A missed call alone does not prove consent to promotional texts.
- Deploy behind a stable **public HTTPS reverse proxy** terminating TLS cleanly.
- Set `APP_ENV=production`, `SMS_MODE=live`, `PUBLIC_BASE_URL=https://your-real-domain.example`, a 32+ char random `APP_SECRET`, `COOKIE_SECURE=true`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER=+1...`, and `REQUIRE_TWILIO_SIGNATURE=true`. Set the matching number in **Settings**.
- Configure Twilio webhooks to `POST https://your-real-domain.example/webhooks/twilio/voice` and `POST https://your-real-domain.example/webhooks/twilio/sms`. Signature verification depends on exact URL scheme, host, path, and query string.
- Review call recording notices/retention laws before enabling `<Record>` in `/webhooks/twilio/voice`.
- Verify carrier conditional call forwarding preserves original caller IDs.
- Use PostgreSQL (`DATABASE_URL=postgresql+psycopg://...`) with automated backups, proxy rate limiting, WAF, log monitoring, and least-privilege network controls (do not expose port `8135` directly to the public internet).

## Routes

| Method & Path | Auth / Verification | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Liveness/readiness check (`SELECT 1` DB probe; `200` or `503`). |
| `GET /login`, `POST /login` | Public (rate-limited) | Sign-in form and credential verification with timing-safe hash check. |
| `POST /logout` | Session + CSRF | Clears session cookie and redirects to `/login`. |
| `GET /` | Session | Tenant-scoped dashboard, pipeline metrics, and recent activity. |
| `POST /leads/new` | Session + CSRF | Create or update a lead by E.164 phone number. |
| `GET /leads/{lead_id}` | Session | Tenant-scoped lead detail, consent status, and message timeline. |
| `POST /leads/{lead_id}/update` | Session + CSRF | Update lead name, service, and pipeline stage. |
| `POST /leads/{lead_id}/consent` | Session + CSRF | Record or revoke documented SMS consent (blocked while opted out). |
| `POST /leads/{lead_id}/send` | Session + CSRF | Send manual SMS (or log `demo-only` in demo mode) if consented and not opted out. |
| `POST /leads/{lead_id}/review` | Session + CSRF | Send Google review request SMS using configured HTTPS review URL. |
| `GET /settings`, `POST /settings` | Session + CSRF | Configure business name, Twilio number, HTTPS review link, and auto-reply settings. |
| `POST /demo/missed-call` | Session + CSRF (`demo`) | Simulate an inbound missed call (`404` when `SMS_MODE=live`). |
| `POST /demo/inbound` | Session + CSRF (`demo`) | Simulate an inbound SMS reply including `STOP`/`START` (`404` when `SMS_MODE=live`). |
| `POST /webhooks/twilio/voice` | `X-Twilio-Signature` (`live`) | Idempotent inbound call webhook (`403` in `demo` mode). |
| `POST /webhooks/twilio/sms` | `X-Twilio-Signature` (`live`) | Idempotent inbound SMS & `STOP`/`START` webhook (`403` in `demo` mode). |

## Security boundaries

See [SECURITY.md](SECURITY.md) for the full security model. Key highlights:
- Strict `business_id` tenant scoping across all queries and lead mutations.
- Salted PBKDF2-SHA256 (`310,000` iterations) passwords, `HttpOnly`/`SameSite=Lax` signed session cookies, CSRF tokens on all authenticated mutations, and per-IP/email login throttling.
- Strict security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and HSTS when `COOKIE_SECURE=true`).
- Hardened Docker container (non-root `app` user, read-only rootfs in Compose, dropped Linux capabilities, `HEALTHCHECK`).

## Automated validation

```bash
pip install -r requirements.txt
pytest -v
ruff check .
bandit -r app/
pip-audit -r requirements.txt
docker compose config -q
```

[CI workflow](https://github.com/cuzzaintit321/reboot-lead-rescue/actions/workflows/tests.yml) executes compile checks, Ruff, Bandit, pytest, Compose validation, and Docker image build on pushes and pull requests. Verify authorized live telephony and messaging integrations separately before production launch.

## Contributing & Changelog

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CHANGELOG.md](CHANGELOG.md)

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.
