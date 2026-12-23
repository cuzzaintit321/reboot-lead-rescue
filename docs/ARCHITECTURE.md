# Architecture

## Overview

Reboot Lead Rescue is a multi-tenant web application designed to capture missed-call leads, track documented SMS opt-in/opt-out consent, manage a lightweight pipeline (`new`, `contacted`, `quoted`, `won`, `lost`), and send manual or auto-reply SMS messages and Google review requests via Twilio.

## System Diagram

```mermaid
flowchart LR
    Operator["Business Operator Browser"] -->|"HTTPS / Session + CSRF"| Proxy["Reverse Proxy (TLS + Rate Limit)"]
    Proxy -->|"HTTP :8135"| App["FastAPI App (app/main.py)"]
    Twilio["Twilio Voice & SMS Webhooks"] -->|"HTTPS POST + X-Twilio-Signature"| Proxy
    App -->|"SQLAlchemy + WAL / Postgres"| DB["SQLite WAL or PostgreSQL"]
    App -->|"HTTPS Basic Auth (httpx, live mode)"| TwilioAPI["Twilio Messages REST API"]
```

## Components

### Application Entry & Configuration (`app/main.py`)
- **`Settings` / `load_settings()`**: Validates environment configuration at import time. Enforces fail-closed rules when `APP_ENV=production` or `SMS_MODE=live`.
- **Middleware stack**:
  - `security_headers_middleware`: Injects `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, and conditional `HSTS`.
  - `SessionMiddleware`: Stores signed session state (`uid`, `csrf`) in `HttpOnly`, `SameSite=Lax` cookies.
  - `CORSMiddleware` (optional): Attached only when `CORS_ORIGINS` is explicitly configured (wildcards forbidden).
- **Lifespan (`lifespan`)**: Creates database schema, seeds initial business/admin account when `ADMIN_EMAIL` and `ADMIN_PASSWORD` are supplied, and disposes database pools on shutdown.

### Persistence & Data Model
All ORM models inherit from `Base` and enforce foreign-key relationships (`PRAGMA foreign_keys=ON` in SQLite):

- **`businesses`**: Tenant record storing business name, unique `slug`, `twilio_number`, HTTPS `review_url`, `auto_reply_enabled`, and `welcome_text`.
- **`users`**: Authenticated operator accounts (`email`, `password_hash`, `business_id`).
- **`leads`**: Customer contacts scoped by `(business_id, phone)` unique constraint, tracking `stage`, `sms_consent`, `consent_note`, and `opted_out`.
- **`messages`**: Inbound/outbound call and SMS audit trail (`direction`, `kind`, `body`, `status`, `provider_sid`).
- **`events`**: Provider webhook deduplication table keyed by unique `provider_sid` (`CallSid` / `MessageSid`).

### Request & Webhook Flows

1. **Operator UI Flow**:
   - Requests authenticate via `POST /login` (protected by `LoginThrottle` and PBKDF2-SHA256 verification).
   - Authenticated routes resolve `current_user()` -> `business_for()` and scope all database queries by `business_id`.
   - Mutating forms verify the session-bound `csrf` token before database modifications.
2. **Demo Simulation Flow (`SMS_MODE=demo`)**:
   - `/demo/missed-call` and `/demo/inbound` simulate calls, inbound replies, and `STOP`/`START` opt-outs locally without making external HTTP calls.
   - Twilio webhook endpoints fail closed (`403`).
3. **Live Twilio Flow (`SMS_MODE=live`)**:
   - Inbound requests to `/webhooks/twilio/voice` and `/webhooks/twilio/sms` verify `X-Twilio-Signature` against `PUBLIC_BASE_URL` + path/query + sorted form parameters.
   - Duplicate webhook deliveries are safely ignored via `record_provider_event_once`.
   - Outbound messages via `send_sms` require `lead.sms_consent == True` and `lead.opted_out == False`, and call `https://api.twilio.com/2010-04-01/Accounts/{TWILIO_SID}/Messages.json` using `httpx.Client` with explicit timeouts and redirects disabled.

## Deployment Topology

- **Container**: Built from `Dockerfile` (`python:3.12-slim`) running as non-root user `app` (`UID 10001`) with built-in `HEALTHCHECK` probing `/health`.
- **Compose**: `compose.yaml` binds `127.0.0.1:8135:8135`, mounts `lead_rescue_data:/app/data`, drops all Linux capabilities, enforces `no-new-privileges`, and mounts the root filesystem `read_only` with `/tmp` on `tmpfs`.
- **Production recommendation**: Terminate TLS at a reverse proxy, set `APP_ENV=production` and `COOKIE_SECURE=true`, use PostgreSQL via `DATABASE_URL`, and configure automated off-host backups.
