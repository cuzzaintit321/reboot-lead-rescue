# Contributing to Lead Rescue

Thank you for your interest in improving Lead Rescue.

## Licensing Notice

This repository is governed by the commercial copyright terms in [LICENSE](LICENSE). Before submitting external patches, confirm licensing expectations with the maintainer via [jasonpauledwards.com](https://jasonpauledwards.com/).

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt ruff bandit pip-audit
```

Run the app locally in explicit development mode (without committing `.env` or databases):

```bash
export APP_ENV=development
export ADMIN_EMAIL=owner@example.com
export ADMIN_PASSWORD='a-unique-dev-password-123'
uvicorn app.main:app --reload --port 8135
```

## Verification Checks

Run all quality and security gates before opening a pull request:

```bash
python -m compileall -q app tests
ruff check .
bandit -r app/
python -m pytest -v
pip-audit -r requirements.txt
docker compose config -q
```

## Pull Request Guidelines

- Keep changes focused and well-tested; add regression tests in `tests/test_app.py` for any security fix, validation rule, or route behavior change.
- Never commit `.env`, SQLite database files, real credentials, API tokens, or sensitive exploit payloads.
- Preserve tenant isolation (`business_id` scoping), CSRF protection, SMS consent/opt-out guardrails, and fail-closed production defaults.
- Update `README.md`, `CHANGELOG.md`, or `docs/ARCHITECTURE.md` if configuration, routes, or architecture change.
