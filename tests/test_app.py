import base64
import hashlib
import hmac
import importlib
import re

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

STRONG_TEST_SECRET = "TestSecret_9f2kL8mQp3vW7xZ1nB5cR4tY6uI0oP2a"
LIVE_TEST_SID = "AC" + ("0123456789abcdef" * 2)
LIVE_TEST_TOKEN = "synthetic_twilio_auth_token_for_tests_only"
LIVE_TEST_NUMBER = "+13215550199"


def _reload_app(monkeypatch, tmp_path, **env_overrides):
    defaults = {
        "APP_ENV": "test",
        "DATABASE_URL": f"sqlite:///{tmp_path / 'test.sqlite3'}",
        "APP_SECRET": STRONG_TEST_SECRET,
        "ADMIN_EMAIL": "admin@example.com",
        "ADMIN_PASSWORD": "a-strong-demo-password",
        "SMS_MODE": "demo",
        "PUBLIC_BASE_URL": "http://localhost:8135",
        "COOKIE_SECURE": "false",
        "TWILIO_ACCOUNT_SID": "",
        "TWILIO_AUTH_TOKEN": "",
        "TWILIO_PHONE_NUMBER": "",
        "REQUIRE_TWILIO_SIGNATURE": "true",
        "CORS_ORIGINS": "",
    }
    defaults.update(env_overrides)
    for key, value in defaults.items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)

    from app import main

    return importlib.reload(main)


def _twilio_signature(token: str, url: str, params: dict[str, str]) -> str:
    signed = url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(token.encode(), signed.encode(), hashlib.sha1).digest()
    return base64.b64encode(digest).decode()


def _extract_csrf(html_body: str) -> str:
    match = re.search(r'name="token" value="([^"]+)"', html_body)
    assert match, "Expected CSRF token hidden input in HTML"
    return match.group(1)


def test_public_signup_is_fail_closed_and_creates_tenant_isolation(tmp_path, monkeypatch):
    main = _reload_app(monkeypatch, tmp_path)
    with TestClient(main.app) as client:
        assert client.get("/signup").status_code == 404

    main = _reload_app(monkeypatch, tmp_path, ENABLE_PUBLIC_SIGNUP="true")
    with TestClient(main.app) as client:
        signup_page = client.get("/signup")
        assert signup_page.status_code == 200
        token = _extract_csrf(signup_page.text)

        create = client.post(
            "/signup",
            data={
                "token": token,
                "business_name": "North Wind HVAC",
                "email": "Owner@Northwind.example",
                "password": "a-unique-owner-passphrase",
            },
            follow_redirects=False,
        )
        assert create.status_code == 303
        assert client.get("/").status_code == 200

        with main.SessionFactory() as db:
            user = db.scalar(
                main.select(main.User).where(main.User.email == "owner@northwind.example")
            )
            business = db.scalar(
                main.select(main.Business).where(main.Business.id == user.business_id)
            )
            assert business is not None
            assert business.slug == "north-wind-hvac"
            other_lead = main.Lead(
                business_id=business.id,
                phone="+13215550999",
                name="North Wind Only",
            )
            db.add(other_lead)
            db.commit()

        assert "North Wind Only" in client.get("/").text

        duplicate = client.post(
            "/signup",
            data={
                "token": token,
                "business_name": "Another Name",
                "email": "owner@northwind.example",
                "password": "another-unique-passphrase",
            },
        )
        assert duplicate.status_code in {400, 403}


def test_demo_flow(tmp_path, monkeypatch):
    main = _reload_app(monkeypatch, tmp_path)
    with TestClient(main.app) as client:
        assert client.get("/health").json() == {"status": "ok", "mode": "demo"}
        assert client.get("/").status_code == 401

        r = client.post(
            "/login",
            data={"email": "admin@example.com", "password": "a-strong-demo-password"},
            follow_redirects=False,
        )
        assert r.status_code == 303
        assert "Good to see you" in client.get("/").text

        with main.SessionFactory() as db:
            user = db.scalar(main.select(main.User).where(main.User.email == "admin@example.com"))
            assert user is not None

        assert client.cookies.get("session")

        # CSRF required on mutating routes
        assert (
            client.post("/leads/new", data={"phone": "+13215550123", "token": "wrong"}).status_code
            == 403
        )

        token = _extract_csrf(client.get("/").text)
        r = client.post(
            "/leads/new",
            data={"token": token, "phone": "+13215550123", "name": "Taylor", "service": "HVAC"},
            follow_redirects=False,
        )
        assert r.status_code == 303
        detail = r.headers["location"]
        assert "Taylor" in client.get(detail).text
        assert client.post("/webhooks/twilio/sms", data={"To": "+13215550123"}).status_code == 403

        # No SMS without consent
        assert (
            client.post(f"{detail}/send", data={"token": token, "body": "Test"}).status_code
            == 400
        )

        r = client.post(
            f"{detail}/consent",
            data={
                "token": token,
                "consent": "yes",
                "consent_note": "Customer opted in on website 2026-11-09",
            },
            follow_redirects=False,
        )
        assert r.status_code == 303

        assert (
            client.post(
                f"{detail}/send",
                data={"token": token, "body": "Hello"},
                follow_redirects=False,
            ).status_code
            == 303
        )
        assert "demo-only" in client.get(detail).text

        assert (
            client.post(
                "/demo/inbound",
                data={"token": token, "phone": "+13215550123", "body": "STOP"},
                follow_redirects=False,
            ).status_code
            == 303
        )
        assert (
            client.post(f"{detail}/send", data={"token": token, "body": "Hello again"}).status_code
            == 400
        )


def test_production_fails_closed_on_weak_or_missing_secret(tmp_path, monkeypatch):
    bad_secrets = [
        None,
        "",
        "short-secret",
        "development-only-secret-not-for-production",
        "replace-with-at-least-32-random-characters",
        "s" * 48,
    ]
    for bad in bad_secrets:
        with pytest.raises(RuntimeError):
            _reload_app(monkeypatch, tmp_path, APP_ENV="production", APP_SECRET=bad)

    with pytest.raises(RuntimeError):
        _reload_app(monkeypatch, tmp_path, APP_ENV="production", CORS_ORIGINS="*")

    main = _reload_app(
        monkeypatch,
        tmp_path,
        APP_ENV="production",
        ADMIN_PASSWORD="replace-with-a-long-unique-password",
    )
    with pytest.raises(RuntimeError):
        main.init_db_and_admin()

    dev_main = _reload_app(monkeypatch, tmp_path, APP_ENV="development", APP_SECRET=None)
    assert len(dev_main.APP_SECRET) >= 32


def test_live_mode_config_validation(tmp_path, monkeypatch):
    base_live = {
        "APP_ENV": "production",
        "SMS_MODE": "live",
        "PUBLIC_BASE_URL": "https://rescue.example.com",
        "COOKIE_SECURE": "true",
        "TWILIO_ACCOUNT_SID": LIVE_TEST_SID,
        "TWILIO_AUTH_TOKEN": LIVE_TEST_TOKEN,
        "TWILIO_PHONE_NUMBER": LIVE_TEST_NUMBER,
        "REQUIRE_TWILIO_SIGNATURE": "true",
    }

    for key, bad_val in [
        ("PUBLIC_BASE_URL", "http://rescue.example.com"),
        ("COOKIE_SECURE", "false"),
        ("REQUIRE_TWILIO_SIGNATURE", "false"),
        ("TWILIO_ACCOUNT_SID", "AC_invalid/path"),
        ("TWILIO_AUTH_TOKEN", ""),
        ("TWILIO_PHONE_NUMBER", "3215550199"),
    ]:
        overrides = {**base_live, key: bad_val}
        with pytest.raises(RuntimeError):
            _reload_app(monkeypatch, tmp_path, **overrides)

    main = _reload_app(monkeypatch, tmp_path, **base_live)
    assert main.SMS_MODE == "live"
    assert main.COOKIE_SECURE is True


def test_twilio_webhook_signature_and_idempotency(tmp_path, monkeypatch):
    main = _reload_app(
        monkeypatch,
        tmp_path,
        APP_ENV="production",
        SMS_MODE="live",
        PUBLIC_BASE_URL="https://rescue.example.com",
        COOKIE_SECURE="true",
        TWILIO_ACCOUNT_SID=LIVE_TEST_SID,
        TWILIO_AUTH_TOKEN=LIVE_TEST_TOKEN,
        TWILIO_PHONE_NUMBER=LIVE_TEST_NUMBER,
        REQUIRE_TWILIO_SIGNATURE="true",
    )

    with TestClient(main.app, base_url="https://rescue.example.com") as client:
        with main.SessionFactory() as db:
            biz = db.scalar(main.select(main.Business))
            assert biz is not None
            biz.twilio_number = LIVE_TEST_NUMBER
            db.commit()

        sms_url = "https://rescue.example.com/webhooks/twilio/sms"
        sms_payload = {
            "From": "+13215550111",
            "To": LIVE_TEST_NUMBER,
            "Body": "Need roof repair quote",
            "MessageSid": "SM1234567890abcdef1234567890abcd",
        }

        # Missing or wrong signature fails closed with 403
        assert client.post("/webhooks/twilio/sms", data=sms_payload).status_code == 403
        assert (
            client.post(
                "/webhooks/twilio/sms",
                data=sms_payload,
                headers={"X-Twilio-Signature": "bad-signature"},
            ).status_code
            == 403
        )

        # Valid signature succeeds and is idempotent on duplicate MessageSid
        sig = _twilio_signature(LIVE_TEST_TOKEN, sms_url, sms_payload)
        resp1 = client.post(
            "/webhooks/twilio/sms",
            data=sms_payload,
            headers={"X-Twilio-Signature": sig},
        )
        assert resp1.status_code == 200
        assert resp1.text == "<Response></Response>"

        resp2 = client.post(
            "/webhooks/twilio/sms",
            data=sms_payload,
            headers={"X-Twilio-Signature": sig},
        )
        assert resp2.status_code == 200

        with main.SessionFactory() as db:
            messages = db.scalars(main.select(main.Message)).all()
            events = db.scalars(main.select(main.Event)).all()
            assert len(messages) == 1
            assert len(events) == 1

        # Voice webhook requires valid signature and CallSid
        voice_url = "https://rescue.example.com/webhooks/twilio/voice"
        voice_payload = {
            "From": "+13215550111",
            "To": LIVE_TEST_NUMBER,
            "CallSid": "CA1234567890abcdef1234567890abcd",
        }
        voice_sig = _twilio_signature(LIVE_TEST_TOKEN, voice_url, voice_payload)
        v1 = client.post(
            "/webhooks/twilio/voice",
            data=voice_payload,
            headers={"X-Twilio-Signature": voice_sig},
        )
        assert v1.status_code == 200
        assert "<Record" in v1.text

        # STOP and START handling via signed SMS webhook
        stop_payload = {
            "From": "+13215550111",
            "To": LIVE_TEST_NUMBER,
            "Body": "STOP",
            "MessageSid": "SM2234567890abcdef1234567890abcd",
        }
        r_stop = client.post(
            "/webhooks/twilio/sms",
            data=stop_payload,
            headers={
                "X-Twilio-Signature": _twilio_signature(LIVE_TEST_TOKEN, sms_url, stop_payload)
            },
        )
        assert r_stop.status_code == 200

        with main.SessionFactory() as db:
            lead = db.scalar(main.select(main.Lead).where(main.Lead.phone == "+13215550111"))
            assert lead is not None
            assert lead.opted_out is True
            assert lead.sms_consent is False

        start_payload = {
            "From": "+13215550111",
            "To": LIVE_TEST_NUMBER,
            "Body": "START",
            "MessageSid": "SM3234567890abcdef1234567890abcd",
        }
        r_start = client.post(
            "/webhooks/twilio/sms",
            data=start_payload,
            headers={
                "X-Twilio-Signature": _twilio_signature(LIVE_TEST_TOKEN, sms_url, start_payload)
            },
        )
        assert r_start.status_code == 200

        with main.SessionFactory() as db:
            lead = db.scalar(main.select(main.Lead).where(main.Lead.phone == "+13215550111"))
            assert lead is not None
            assert lead.opted_out is False
            assert lead.sms_consent is False


def test_outbound_twilio_http_mock_and_failure_handling(tmp_path, monkeypatch):
    main = _reload_app(
        monkeypatch,
        tmp_path,
        APP_ENV="production",
        SMS_MODE="live",
        PUBLIC_BASE_URL="https://rescue.example.com",
        COOKIE_SECURE="true",
        TWILIO_ACCOUNT_SID=LIVE_TEST_SID,
        TWILIO_AUTH_TOKEN=LIVE_TEST_TOKEN,
        TWILIO_PHONE_NUMBER=LIVE_TEST_NUMBER,
        REQUIRE_TWILIO_SIGNATURE="true",
    )

    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"sid": "SM9999999999abcdef1234567890abcd"}

    class FakeClient:
        def __init__(self, *, timeout, follow_redirects):
            captured["timeout"] = timeout
            captured["follow_redirects"] = follow_redirects

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, *, auth, data):
            captured["url"] = url
            captured["auth"] = auth
            captured["data"] = data
            return FakeResponse()

    monkeypatch.setattr(main.httpx, "Client", FakeClient)
    main.init_db_and_admin()

    with main.SessionFactory() as db:
        biz = main.Business(name="Acme", slug="acme", twilio_number=LIVE_TEST_NUMBER)
        db.add(biz)
        db.flush()
        lead = main.Lead(
            business_id=biz.id,
            phone="+13215550123",
            sms_consent=True,
            consent_note="Web form opt-in 2026-12-01",
        )
        db.add(lead)
        db.flush()

        status = main.send_sms(db, biz, lead, "Hello from live mode")
        db.commit()
        assert status == "submitted"
        assert captured["follow_redirects"] is False
        assert captured["url"].endswith(f"/Accounts/{LIVE_TEST_SID}/Messages.json")
        assert captured["auth"] == (LIVE_TEST_SID, LIVE_TEST_TOKEN)

    class FailingClient(FakeClient):
        def post(self, url, *, auth, data):
            raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(main.httpx, "Client", FailingClient)
    with main.SessionFactory() as db:
        biz = db.scalar(main.select(main.Business).where(main.Business.slug == "acme"))
        lead = db.scalar(main.select(main.Lead).where(main.Lead.business_id == biz.id))
        status = main.send_sms(db, biz, lead, "Second message")
        db.commit()
        assert status == "failed"


def test_security_headers_cookies_xss_and_tenant_isolation(tmp_path, monkeypatch):
    main = _reload_app(
        monkeypatch,
        tmp_path,
        APP_ENV="production",
        COOKIE_SECURE="true",
        PUBLIC_BASE_URL="https://rescue.example.com",
    )

    with TestClient(main.app, base_url="https://rescue.example.com") as client:
        r_login_page = client.get("/login")
        assert r_login_page.headers["X-Content-Type-Options"] == "nosniff"
        assert r_login_page.headers["X-Frame-Options"] == "DENY"
        assert r_login_page.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert "script-src 'none'" in r_login_page.headers["Content-Security-Policy"]
        assert r_login_page.headers["Cache-Control"] == "no-store"
        assert "max-age=31536000" in r_login_page.headers["Strict-Transport-Security"]

        r_login = client.post(
            "/login",
            data={"email": "admin@example.com", "password": "a-strong-demo-password"},
            follow_redirects=False,
        )
        assert r_login.status_code == 303
        set_cookie = r_login.headers["set-cookie"].lower()
        assert "httponly" in set_cookie
        assert "samesite=lax" in set_cookie
        assert "secure" in set_cookie

        with main.SessionFactory() as db:
            other_biz = main.Business(
                name="Other Co",
                slug="other-co",
                twilio_number="+13215550888",
            )
            db.add(other_biz)
            db.flush()
            other_lead = main.Lead(business_id=other_biz.id, phone="+13215550999", name="Private")
            db.add(other_lead)
            db.commit()
            other_lead_id = other_lead.id

        # Tenant isolation: cannot access or mutate another business's lead
        token = _extract_csrf(client.get("/").text)
        assert client.get(f"/leads/{other_lead_id}").status_code == 404
        assert (
            client.post(
                f"/leads/{other_lead_id}/update",
                data={"token": token, "stage": "won", "name": "Hacked"},
            ).status_code
            == 404
        )

        # Settings validation: reject javascript: URL, userinfo URL, and duplicate twilio_number
        for bad_url in [
            "javascript:alert(1)",
            "http://example.com/review",
            "https://user:pass@example.com/review",
        ]:
            resp = client.post(
                "/settings",
                data={"token": token, "name": "Acme", "review_url": bad_url},
            )
            assert resp.status_code == 400

        dup_phone_resp = client.post(
            "/settings",
            data={"token": token, "name": "Acme", "twilio_number": "+13215550888"},
        )
        assert dup_phone_resp.status_code == 400

        # XSS payload is HTML-escaped in templates
        xss = "<script>alert(1)</script>"
        r_xss = client.post(
            "/leads/new",
            data={"token": token, "phone": "+13215550777", "name": xss, "service": xss},
            follow_redirects=False,
        )
        assert r_xss.status_code == 303
        lead_html = client.get(r_xss.headers["location"]).text
        assert xss not in lead_html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in lead_html


def test_sqlite_wal_health_and_login_rate_limit(tmp_path, monkeypatch):
    main = _reload_app(monkeypatch, tmp_path)
    with TestClient(main.app) as client:
        with main.SessionFactory() as db:
            journal_mode = db.execute(main.text("PRAGMA journal_mode")).scalar()
            foreign_keys = db.execute(main.text("PRAGMA foreign_keys")).scalar()
            assert str(journal_mode).lower() == "wal"
            assert foreign_keys == 1

        # Trigger login throttle after 10 failures
        for _ in range(10):
            resp = client.post(
                "/login",
                data={"email": "admin@example.com", "password": "wrong-password"},
            )
            assert resp.status_code == 401

        throttled = client.post(
            "/login",
            data={"email": "admin@example.com", "password": "a-strong-demo-password"},
        )
        assert throttled.status_code == 429

        # Health returns 503 when DB check fails without leaking internals
        def broken_execute(*_args, **_kwargs):
            raise SQLAlchemyError("sensitive db detail")

        monkeypatch.setattr(main.Session, "execute", broken_execute)
        health_fail = client.get("/health")
        assert health_fail.status_code == 503
        assert health_fail.json()["status"] == "error"
        assert "sensitive" not in health_fail.text


def test_review_missed_call_logout_and_cors_allowlist(tmp_path, monkeypatch):
    main = _reload_app(
        monkeypatch,
        tmp_path,
        CORS_ORIGINS="https://app.example.com",
    )
    with TestClient(main.app) as client:
        r_cors = client.options(
            "/health",
            headers={
                "Origin": "https://app.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert r_cors.headers.get("access-control-allow-origin") == "https://app.example.com"
        assert "access-control-allow-credentials" not in r_cors.headers

        client.post(
            "/login",
            data={"email": "admin@example.com", "password": "a-strong-demo-password"},
            follow_redirects=False,
        )
        token = _extract_csrf(client.get("/").text)

        # Configure settings with HTTPS review link & auto-reply enabled
        r_set = client.post(
            "/settings",
            data={
                "token": token,
                "name": "Acme HVAC",
                "twilio_number": "+13215550100",
                "review_url": "https://g.page/r/acme-hvac/review",
                "welcome_text": "Sorry we missed your call!",
                "auto_reply_enabled": "yes",
            },
            follow_redirects=False,
        )
        assert r_set.status_code == 303

        # Missed call before consent does not send auto-reply
        r_call1 = client.post(
            "/demo/missed-call",
            data={"token": token, "phone": "+13215550144"},
            follow_redirects=False,
        )
        assert r_call1.status_code == 303
        detail = r_call1.headers["location"]
        assert "Sorry we missed your call!" not in client.get(detail).text

        # Grant consent, then missed call triggers demo auto-reply and review request works
        client.post(
            f"{detail}/consent",
            data={
                "token": token,
                "consent": "yes",
                "consent_note": "Signed service intake form 2026-12-01",
            },
            follow_redirects=False,
        )
        client.post(
            "/demo/missed-call",
            data={"token": token, "phone": "+13215550144"},
            follow_redirects=False,
        )
        assert "Sorry we missed your call!" in client.get(detail).text

        r_review = client.post(
            f"{detail}/review",
            data={"token": token},
            follow_redirects=False,
        )
        assert r_review.status_code == 303
        assert "honest Google review" in client.get(detail).text

        # Opt-out prevents re-granting consent through admin UI
        client.post(
            "/demo/inbound",
            data={"token": token, "phone": "+13215550144", "body": "STOP"},
            follow_redirects=False,
        )
        r_reconsent = client.post(
            f"{detail}/consent",
            data={
                "token": token,
                "consent": "yes",
                "consent_note": "Trying to bypass STOP opt-out",
            },
        )
        assert r_reconsent.status_code == 400

        # Logout clears session
        assert (
            client.post("/logout", data={"token": token}, follow_redirects=False).status_code == 303
        )
        assert client.get("/").status_code == 401
