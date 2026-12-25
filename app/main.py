"""Lead Rescue: small multi-tenant lead and review workflow MVP.

Twilio webhooks require a valid signature; demo actions never send messages.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
import unicodedata
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    func,
    select,
    text,
)
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)
from starlette.middleware.sessions import SessionMiddleware

ROOT = Path(__file__).resolve().parent
logger = logging.getLogger("lead_rescue")

STAGES = ("new", "contacted", "quoted", "won", "lost")
E164 = re.compile(r"^\+[1-9][0-9]{7,14}$")
TWILIO_SID_RE = re.compile(r"^AC[0-9a-fA-F]{32}$")
VALID_APP_ENVS = {"production", "development", "test"}
VALID_SMS_MODES = {"demo", "live"}
OPT_OUT_KEYWORDS = frozenset({"STOP", "STOPALL", "UNSUBSCRIBE", "CANCEL", "END", "QUIT"})
OPT_IN_KEYWORDS = frozenset({"START", "UNSTOP"})
PREDICTABLE_PREFIXES = (
    "replace-with-",
    "development-only-",
    "changeme",
    "placeholder",
    "example-",
)
PREDICTABLE_VALUES = frozenset({"default", "insecure", "changeme", "testing"})


def _parse_bool_env(name: str, default: bool | None = None) -> bool | None:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(f"{name} must be a boolean value (true/false)")


def _parse_int_env(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if value < minimum:
        raise RuntimeError(f"{name} must be at least {minimum}")
    return value


def is_valid_https_url(url: str, *, allow_path: bool = True) -> bool:
    if not url or len(url) > 1200:
        return False
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        return False
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return False
    if parts.username or parts.password:
        return False
    if not allow_path and (parts.path not in {"", "/"} or parts.query or parts.fragment):
        return False
    return True


def is_predictable_value(value: str) -> bool:
    lowered = value.strip().lower()
    return lowered.startswith(PREDICTABLE_PREFIXES) or lowered in PREDICTABLE_VALUES


def resolve_app_secret(app_env: str, raw_secret: str) -> str:
    secret = raw_secret.strip()
    if secret:
        if len(secret) < 32 or is_predictable_value(secret):
            raise RuntimeError(
                "APP_SECRET must be at least 32 characters and not a predictable placeholder"
            )
        if app_env == "production" and len(set(secret)) < 8:
            raise RuntimeError("APP_SECRET lacks sufficient entropy for production")
        return secret
    if app_env in {"development", "test"}:
        logger.warning(
            "APP_SECRET is unset in %s mode; generating an ephemeral per-process secret",
            app_env,
        )
        return secrets.token_urlsafe(48)
    raise RuntimeError(
        "APP_SECRET must be set (at least 32 random characters) when APP_ENV=production"
    )


@dataclass(frozen=True)
class Settings:
    app_env: str
    database_url: str
    app_secret: str
    sms_mode: str
    public_base_url: str
    twilio_sid: str
    twilio_token: str
    twilio_number: str
    require_twilio_signature: bool
    cookie_secure: bool
    session_max_age: int
    cors_origins: tuple[str, ...]
    enable_public_signup: bool


def load_settings() -> Settings:
    app_env = os.getenv("APP_ENV", "production").strip().lower()
    if app_env not in VALID_APP_ENVS:
        raise RuntimeError("APP_ENV must be production, development, or test")

    sms_mode = os.getenv("SMS_MODE", "demo").strip().lower()
    if sms_mode not in VALID_SMS_MODES:
        raise RuntimeError("SMS_MODE must be demo or live")

    default_db = f"sqlite:///{ROOT.parent / 'data' / 'lead_rescue.sqlite3'}"
    database_url = os.getenv("DATABASE_URL", default_db).strip()
    if not database_url:
        raise RuntimeError("DATABASE_URL cannot be empty")

    public_base_url = os.getenv("PUBLIC_BASE_URL", "http://localhost:8135").strip().rstrip("/")
    twilio_sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    twilio_token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    twilio_number = os.getenv("TWILIO_PHONE_NUMBER", "").strip()
    require_sig = bool(_parse_bool_env("REQUIRE_TWILIO_SIGNATURE", default=True))

    cookie_env = _parse_bool_env("COOKIE_SECURE", default=None)
    if cookie_env is None:
        cookie_secure = (
            app_env == "production"
            or sms_mode == "live"
            or public_base_url.startswith("https://")
        )
    else:
        cookie_secure = cookie_env

    session_max_age = _parse_int_env("SESSION_MAX_AGE", 43200, minimum=300)

    raw_cors = os.getenv("CORS_ORIGINS", "")
    cors_origins = tuple(origin.strip() for origin in raw_cors.split(",") if origin.strip())
    if "*" in cors_origins:
        raise RuntimeError("Wildcard CORS_ORIGINS='*' is not permitted")
    enable_public_signup = bool(_parse_bool_env("ENABLE_PUBLIC_SIGNUP", default=False))

    app_secret = resolve_app_secret(app_env, os.getenv("APP_SECRET", ""))

    if sms_mode == "live":
        if not TWILIO_SID_RE.fullmatch(twilio_sid):
            raise RuntimeError("Live mode requires a valid TWILIO_ACCOUNT_SID (AC...)")
        if not twilio_token or any(ch.isspace() for ch in twilio_token):
            raise RuntimeError("Live mode requires TWILIO_AUTH_TOKEN")
        if not E164.fullmatch(twilio_number):
            raise RuntimeError("Live mode requires TWILIO_PHONE_NUMBER in E.164 format")
        if not require_sig:
            raise RuntimeError("Live mode requires REQUIRE_TWILIO_SIGNATURE=true")
        if not cookie_secure:
            raise RuntimeError("Live mode requires COOKIE_SECURE=true")
        if not is_valid_https_url(public_base_url, allow_path=False):
            raise RuntimeError(
                "Live mode requires PUBLIC_BASE_URL to be a clean public https:// origin"
            )

    return Settings(
        app_env=app_env,
        database_url=database_url,
        app_secret=app_secret,
        sms_mode=sms_mode,
        public_base_url=public_base_url,
        twilio_sid=twilio_sid,
        twilio_token=twilio_token,
        twilio_number=twilio_number,
        require_twilio_signature=require_sig,
        cookie_secure=cookie_secure,
        session_max_age=session_max_age,
        cors_origins=cors_origins,
        enable_public_signup=enable_public_signup,
    )


SETTINGS = load_settings()
APP_ENV = SETTINGS.app_env
DATABASE_URL = SETTINGS.database_url
APP_SECRET = SETTINGS.app_secret
SMS_MODE = SETTINGS.sms_mode
PUBLIC_BASE_URL = SETTINGS.public_base_url
TWILIO_SID = SETTINGS.twilio_sid
TWILIO_TOKEN = SETTINGS.twilio_token
TWILIO_NUMBER = SETTINGS.twilio_number
REQUIRE_TWILIO_SIGNATURE = SETTINGS.require_twilio_signature
COOKIE_SECURE = SETTINGS.cookie_secure
ENABLE_PUBLIC_SIGNUP = SETTINGS.enable_public_signup


class Base(DeclarativeBase):
    pass


class Business(Base):
    __tablename__ = "businesses"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160))
    slug: Mapped[str] = mapped_column(String(80), unique=True)
    twilio_number: Mapped[str] = mapped_column(String(24), default="")
    review_url: Mapped[str] = mapped_column(String(1200), default="")
    auto_reply_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    welcome_text: Mapped[str] = mapped_column(
        String(600),
        default="Thanks for calling! We missed you. How can we help?",
    )


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    business_id: Mapped[int] = mapped_column(ForeignKey("businesses.id"))
    email: Mapped[str] = mapped_column(String(255), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    business: Mapped[Business] = relationship()


class Lead(Base):
    __tablename__ = "leads"
    __table_args__ = (UniqueConstraint("business_id", "phone", name="uq_lead_business_phone"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    business_id: Mapped[int] = mapped_column(ForeignKey("businesses.id"), index=True)
    name: Mapped[str] = mapped_column(String(130), default="")
    phone: Mapped[str] = mapped_column(String(25))
    service: Mapped[str] = mapped_column(String(220), default="")
    stage: Mapped[str] = mapped_column(String(32), default="new")
    # Requires affirmative, documented opt-in from the person before outbound SMS.
    sms_consent: Mapped[bool] = mapped_column(Boolean, default=False)
    consent_note: Mapped[str] = mapped_column(String(500), default="")
    opted_out: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Message(Base):
    __tablename__ = "messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    business_id: Mapped[int] = mapped_column(ForeignKey("businesses.id"), index=True)
    lead_id: Mapped[int] = mapped_column(ForeignKey("leads.id"), index=True)
    direction: Mapped[str] = mapped_column(String(12))
    kind: Mapped[str] = mapped_column(String(32), default="sms")
    body: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="logged")
    provider_sid: Mapped[str] = mapped_column(String(100), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    business_id: Mapped[int] = mapped_column(ForeignKey("businesses.id"), index=True)
    provider_sid: Mapped[str] = mapped_column(String(100), unique=True)
    kind: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


def _sqlite_path_from_url(database_url: str) -> Path | None:
    if not database_url.startswith("sqlite:///"):
        return None
    raw_path = database_url.removeprefix("sqlite:///").split("?", 1)[0]
    if not raw_path or raw_path == ":memory:":
        return None
    return Path(raw_path)


def create_db_engine(database_url: str):
    is_sqlite = database_url.startswith("sqlite")
    if is_sqlite:
        db_file = _sqlite_path_from_url(database_url)
        if db_file is not None:
            db_file.parent.mkdir(parents=True, exist_ok=True)
        eng = create_engine(
            database_url,
            connect_args={"check_same_thread": False, "timeout": 15},
            pool_pre_ping=True,
        )

        @event.listens_for(eng, "connect")
        def _configure_sqlite(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

        return eng

    return create_engine(database_url, pool_pre_ping=True)


engine = create_db_engine(DATABASE_URL)
SessionFactory = sessionmaker(bind=engine, expire_on_commit=False)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return f"pbkdf2_sha256$310000${salt.hex()}${digest.hex()}"


def valid_password(password: str, stored: str) -> bool:
    try:
        _, rounds, salt, digest = stored.split("$")
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(actual, bytes.fromhex(digest))
    except (ValueError, TypeError):
        return False


_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(24))


class LoginThrottle:
    """Bounded in-memory sliding-window tracker for failed login attempts."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 300, max_keys: int = 10_000):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._attempts: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def is_limited(self, client_ip: str, email: str) -> bool:
        now = time.monotonic()
        key = (client_ip, email)
        with self._lock:
            bucket = self._attempts.get(key)
            if not bucket:
                return False
            self._prune(bucket, now)
            if not bucket:
                self._attempts.pop(key, None)
                return False
            return len(bucket) >= self.max_attempts

    def record_failure(self, client_ip: str, email: str) -> None:
        now = time.monotonic()
        key = (client_ip, email)
        with self._lock:
            if key not in self._attempts and len(self._attempts) >= self.max_keys:
                oldest_key = next(iter(self._attempts))
                self._attempts.pop(oldest_key, None)
            bucket = self._attempts[key]
            self._prune(bucket, now)
            bucket.append(now)

    def clear(self, client_ip: str, email: str) -> None:
        with self._lock:
            self._attempts.pop((client_ip, email), None)


login_throttle = LoginThrottle()


def init_db_and_admin() -> None:
    Base.metadata.create_all(engine)
    email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    password = os.getenv("ADMIN_PASSWORD", "")
    if not email and not password:
        return
    if not email or not password:
        raise RuntimeError("Both ADMIN_EMAIL and ADMIN_PASSWORD must be set together")
    if "@" not in email or "." not in email.split("@", 1)[-1]:
        raise RuntimeError("ADMIN_EMAIL must be a valid email address")
    if len(password) < 12 or is_predictable_value(password):
        raise RuntimeError(
            "ADMIN_PASSWORD must be at least 12 characters and not a predictable placeholder"
        )
    with SessionFactory() as db:
        user = db.scalar(select(User).where(User.email == email))
        if not user:
            slug = "initial-business"
            b = db.scalar(select(Business).where(Business.slug == slug))
            if not b:
                biz_name = os.getenv("BUSINESS_NAME", "My Business").strip() or "My Business"
                b = Business(name=biz_name, slug=slug)
                db.add(b)
                db.flush()
            db.add(User(business_id=b.id, email=email, password_hash=hash_password(password)))
            db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db_and_admin()
    try:
        yield
    finally:
        engine.dispose()


app = FastAPI(
    title="Reboot Lead Rescue",
    docs_url=None,
    redoc_url=None,
    openapi_url=None if APP_ENV == "production" else "/openapi.json",
    lifespan=lifespan,
)

if SETTINGS.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(SETTINGS.cors_origins),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
        allow_credentials=False,
    )

app.add_middleware(
    SessionMiddleware,
    secret_key=APP_SECRET,
    https_only=COOKIE_SECURE,
    same_site="lax",
    max_age=SETTINGS.session_max_age,
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        (
            "default-src 'self'; style-src 'self'; script-src 'none'; "
            "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        ),
    )
    if COOKIE_SECURE:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    if not request.url.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error for %s %s", request.method, request.url.path, exc_info=exc)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")
templates = Jinja2Templates(directory=str(ROOT / "templates"))


def db_session():
    with SessionFactory() as db:
        yield db


DbSession = Annotated[Session, Depends(db_session)]


def page(request: Request, template: str, **kwargs):
    return templates.TemplateResponse(
        request,
        template,
        {
            "request": request,
            "mode": SMS_MODE,
            "public_base_url": PUBLIC_BASE_URL,
            "enable_public_signup": ENABLE_PUBLIC_SIGNUP,
            **kwargs,
        },
    )


def redirect(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def current_user(request: Request, db: Session) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if isinstance(uid, int) and not isinstance(uid, bool) else None
    if not user:
        raise HTTPException(401, "Sign in required")
    return user


def business_for(request: Request, db: Session) -> Business:
    return current_user(request, db).business


def csrf(request: Request, token: str) -> None:
    expected = request.session.get("csrf")
    if (
        not isinstance(expected, str)
        or not expected
        or not hmac.compare_digest(token or "", expected)
    ):
        raise HTTPException(403, "Invalid form token")


def context(request: Request, db: Session) -> dict:
    b = business_for(request, db)
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return {"business": b, "token": request.session["csrf"]}


def lead_for(db: Session, business_id: int, lead_id: int) -> Lead:
    lead = db.scalar(select(Lead).where(Lead.id == lead_id, Lead.business_id == business_id))
    if not lead:
        raise HTTPException(404, "Lead not found")
    return lead


def get_or_create_lead(db: Session, b: Business, phone: str) -> Lead:
    lead = db.scalar(select(Lead).where(Lead.business_id == b.id, Lead.phone == phone))
    if lead:
        return lead
    try:
        with db.begin_nested():
            lead = Lead(business_id=b.id, phone=phone)
            db.add(lead)
            db.flush()
        return lead
    except IntegrityError:
        existing = db.scalar(select(Lead).where(Lead.business_id == b.id, Lead.phone == phone))
        if existing:
            return existing
        raise


def log_message(
    db: Session,
    b: Business,
    lead: Lead,
    direction: str,
    body: str,
    kind: str = "sms",
    status: str = "logged",
    provider_sid: str = "",
) -> Message:
    msg = Message(
        business_id=b.id,
        lead_id=lead.id,
        direction=direction,
        body=body,
        kind=kind,
        status=status,
        provider_sid=provider_sid,
    )
    db.add(msg)
    return msg


def post_twilio_sms(to_phone: str, from_phone: str, body: str) -> str:
    if not TWILIO_SID_RE.fullmatch(TWILIO_SID):
        raise ValueError("Invalid Twilio account configuration")
    endpoint = f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_SID}/Messages.json"
    timeout = httpx.Timeout(10.0, connect=5.0)
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.post(
            endpoint,
            auth=(TWILIO_SID, TWILIO_TOKEN),
            data={"To": to_phone, "From": from_phone, "Body": body},
        )
        resp.raise_for_status()
        payload = resp.json()
    return str(payload.get("sid", ""))


def send_sms(db: Session, b: Business, lead: Lead, body: str, kind: str = "sms") -> str:
    if not lead.sms_consent or lead.opted_out:
        raise ValueError("Outbound SMS requires recorded consent and no opt-out")
    if SMS_MODE == "demo":
        log_message(db, b, lead, "outbound", body, kind, "demo-only")
        return "demo-only"
    if not b.twilio_number or b.twilio_number != TWILIO_NUMBER:
        raise ValueError("Verified Twilio sending number not configured for this business")
    try:
        provider_sid = post_twilio_sms(lead.phone, b.twilio_number, body)
        log_message(db, b, lead, "outbound", body, kind, "submitted", provider_sid)
        return "submitted"
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning(
            "Outbound Twilio SMS failed for business=%s lead=%s (%s)",
            b.id,
            lead.id,
            type(exc).__name__,
        )
        log_message(db, b, lead, "outbound", body, kind, "failed")
        return "failed"


def verify_twilio(request: Request, payload: dict[str, str]) -> None:
    if SMS_MODE != "live":
        raise HTTPException(403, "Provider webhooks disabled in demo mode")
    if not TWILIO_TOKEN:
        raise HTTPException(503, "Twilio verification unavailable")
    signature = request.headers.get("X-Twilio-Signature", "")
    # Must match the exact publicly accessible URL configured in Twilio.
    url = PUBLIC_BASE_URL + request.url.path
    if request.url.query:
        url += "?" + request.url.query
    # Twilio's form-encoded request scheme: URL followed by alphabetical key/value pairs.
    signed = url + "".join(k + payload[k] for k in sorted(payload))
    expected = base64.b64encode(
        hmac.new(TWILIO_TOKEN.encode(), signed.encode(), hashlib.sha1).digest()
    ).decode()
    if not signature or not hmac.compare_digest(expected, signature):
        raise HTTPException(403, "Bad webhook signature")


async def parse_twilio_form(request: Request) -> dict[str, str]:
    try:
        form = await request.form()
    except Exception as exc:
        raise HTTPException(400, "Invalid form payload") from exc
    payload: dict[str, str] = {}
    for key, value in form.items():
        if not isinstance(value, str):
            raise HTTPException(400, "Unexpected multipart field")
        payload[key] = value
    return payload


def inbound_business(db: Session, to_number: str) -> Business:
    cleaned = to_number.strip()
    if not E164.fullmatch(cleaned):
        raise HTTPException(400, "Invalid destination number")
    b = db.scalar(select(Business).where(Business.twilio_number == cleaned))
    if not b:
        raise HTTPException(404, "Unknown destination")
    return b


def record_provider_event_once(db: Session, business_id: int, provider_sid: str, kind: str) -> bool:
    if db.scalar(select(Event.id).where(Event.provider_sid == provider_sid)):
        return False
    try:
        with db.begin_nested():
            db.add(Event(business_id=business_id, provider_sid=provider_sid, kind=kind))
            db.flush()
        return True
    except IntegrityError:
        return False


@app.get("/health")
def health(db: DbSession):
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        logger.warning("Database readiness check failed")
        return JSONResponse({"status": "error", "mode": SMS_MODE}, status_code=503)
    return {"status": "ok", "mode": SMS_MODE}


@app.get("/login", response_class=HTMLResponse)
def login_view(request: Request):
    return page(request, "login.html", error=None)


@app.post("/login")
def login(
    request: Request,
    db: DbSession,
    email: str = Form(...),
    password: str = Form(...),
):
    normalized_email = email.strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    if login_throttle.is_limited(client_ip, normalized_email):
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "request": request,
                "error": "Too many sign-in attempts. Please wait a few minutes and try again.",
                "mode": SMS_MODE,
                "public_base_url": PUBLIC_BASE_URL,
            },
            status_code=429,
        )

    user = db.scalar(select(User).where(User.email == normalized_email))
    candidate_hash = user.password_hash if user else _DUMMY_PASSWORD_HASH
    password_ok = valid_password(password, candidate_hash)
    if not user or not password_ok:
        login_throttle.record_failure(client_ip, normalized_email)
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "request": request,
                "error": "Incorrect email or password",
                "mode": SMS_MODE,
                "public_base_url": PUBLIC_BASE_URL,
            },
            status_code=401,
        )

    login_throttle.clear(client_ip, normalized_email)
    request.session.clear()
    request.session["uid"] = user.id
    request.session["csrf"] = secrets.token_urlsafe(32)
    return redirect("/")


def signup_slug(name: str) -> str:
    normalized = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", normalized.lower()).strip("-")
    return (slug or "business")[:80]


@app.get("/signup", response_class=HTMLResponse)
def signup_view(request: Request):
    if not ENABLE_PUBLIC_SIGNUP:
        raise HTTPException(404)
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return page(request, "signup.html", error=None, token=request.session["csrf"])


@app.post("/signup")
def signup(
    request: Request,
    db: DbSession,
    business_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    token: str = Form(...),
):
    if not ENABLE_PUBLIC_SIGNUP:
        raise HTTPException(404)
    csrf(request, token)

    cleaned_name = business_name.strip()
    normalized_email = email.strip().lower()
    if not cleaned_name or len(cleaned_name) > 160:
        raise HTTPException(400, "Enter a valid business name")
    if "@" not in normalized_email or "." not in normalized_email.split("@", 1)[-1]:
        raise HTTPException(400, "Enter a valid email address")
    if len(password) < 12 or is_predictable_value(password):
        raise HTTPException(400, "Password must be at least 12 characters and not a placeholder")
    if db.scalar(select(User.id).where(User.email == normalized_email)):
        raise HTTPException(400, "An account already exists for this email")

    base_slug = signup_slug(cleaned_name)
    slug = base_slug
    suffix = 2
    while db.scalar(select(Business.id).where(Business.slug == slug)):
        suffix_text = f"-{suffix}"
        slug = (base_slug[: 80 - len(suffix_text)] + suffix_text)
        suffix += 1

    business = Business(name=cleaned_name, slug=slug)
    db.add(business)
    db.flush()
    user = User(
        business_id=business.id,
        email=normalized_email,
        password_hash=hash_password(password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(400, "Unable to create account") from exc

    request.session.clear()
    request.session["uid"] = user.id
    request.session["csrf"] = secrets.token_urlsafe(32)
    return redirect("/")


@app.post("/logout")
def logout(request: Request, token: str = Form(...)):
    csrf(request, token)
    request.session.clear()
    return redirect("/login")


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: DbSession):
    c = context(request, db)
    b = c["business"]
    leads = db.scalars(
        select(Lead).where(Lead.business_id == b.id).order_by(Lead.created_at.desc())
    ).all()
    messages = db.scalars(
        select(Message)
        .where(Message.business_id == b.id)
        .order_by(Message.created_at.desc())
        .limit(7)
    ).all()
    stats = {
        "leads": len(leads),
        "new": sum(lead.stage == "new" for lead in leads),
        "won": sum(lead.stage == "won" for lead in leads),
        "messages": db.scalar(select(func.count(Message.id)).where(Message.business_id == b.id))
        or 0,
    }
    return page(request, "dashboard.html", **c, leads=leads, messages=messages, stats=stats)


@app.post("/leads/new")
def add_lead(
    request: Request,
    db: DbSession,
    phone: str = Form(...),
    name: str = Form(""),
    service: str = Form(""),
    token: str = Form(...),
):
    csrf(request, token)
    b = business_for(request, db)
    cleaned_phone = phone.strip()
    if not E164.fullmatch(cleaned_phone):
        raise HTTPException(400, "Phone must be in E.164 format, e.g. +13215550123")
    lead = get_or_create_lead(db, b, cleaned_phone)
    lead.name = name.strip()[:130]
    lead.service = service.strip()[:220]
    db.commit()
    return redirect(f"/leads/{lead.id}")


@app.get("/leads/{lead_id}", response_class=HTMLResponse)
def lead_view(request: Request, lead_id: int, db: DbSession):
    c = context(request, db)
    lead = lead_for(db, c["business"].id, lead_id)
    messages = db.scalars(
        select(Message)
        .where(Message.lead_id == lead.id, Message.business_id == c["business"].id)
        .order_by(Message.created_at.asc())
    ).all()
    return page(request, "lead.html", **c, lead=lead, messages=messages, stages=STAGES)


@app.post("/leads/{lead_id}/update")
def update_lead(
    request: Request,
    lead_id: int,
    db: DbSession,
    stage: str = Form(...),
    name: str = Form(""),
    service: str = Form(""),
    token: str = Form(...),
):
    csrf(request, token)
    b = business_for(request, db)
    lead = lead_for(db, b.id, lead_id)
    if stage not in STAGES:
        raise HTTPException(400, "Invalid stage")
    lead.stage = stage
    lead.name = name.strip()[:130]
    lead.service = service.strip()[:220]
    db.commit()
    return redirect(f"/leads/{lead_id}")


@app.post("/leads/{lead_id}/consent")
def record_consent(
    request: Request,
    lead_id: int,
    db: DbSession,
    consent_note: str = Form(""),
    consent: str = Form("no"),
    token: str = Form(...),
):
    csrf(request, token)
    b = business_for(request, db)
    lead = lead_for(db, b.id, lead_id)
    if consent == "yes":
        if lead.opted_out:
            raise HTTPException(
                400,
                "Contact opted out; they must reply START before consent can be recorded",
            )
        if len(consent_note.strip()) < 12:
            raise HTTPException(
                400, "Record how and when the person consented (at least 12 characters)"
            )
    lead.sms_consent = consent == "yes"
    lead.consent_note = consent_note.strip()[:500] if lead.sms_consent else ""
    db.commit()
    return redirect(f"/leads/{lead_id}")


@app.post("/leads/{lead_id}/send")
def manual_send(
    request: Request,
    lead_id: int,
    db: DbSession,
    body: str = Form(...),
    token: str = Form(...),
):
    csrf(request, token)
    b = business_for(request, db)
    lead = lead_for(db, b.id, lead_id)
    cleaned_body = body.strip()
    if not cleaned_body or len(cleaned_body) > 1000:
        raise HTTPException(400, "Message must be 1–1000 characters")
    try:
        send_sms(db, b, lead, cleaned_body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    db.commit()
    return redirect(f"/leads/{lead_id}")


@app.post("/leads/{lead_id}/review")
def request_review(
    request: Request,
    lead_id: int,
    db: DbSession,
    token: str = Form(...),
):
    csrf(request, token)
    b = business_for(request, db)
    lead = lead_for(db, b.id, lead_id)
    if not is_valid_https_url(b.review_url):
        raise HTTPException(400, "Configure an HTTPS review link in Settings")
    body = (
        f"Thanks for choosing {b.name}! If you'd like to share your experience, "
        f"please leave an honest Google review: {b.review_url} Reply STOP to opt out."
    )
    try:
        send_sms(db, b, lead, body, "review")
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    db.commit()
    return redirect(f"/leads/{lead_id}")


@app.get("/settings", response_class=HTMLResponse)
def settings(request: Request, db: DbSession):
    return page(request, "settings.html", **context(request, db))


@app.post("/settings")
def save_settings(
    request: Request,
    db: DbSession,
    name: str = Form(...),
    review_url: str = Form(""),
    welcome_text: str = Form(""),
    twilio_number: str = Form(""),
    auto_reply_enabled: str = Form("no"),
    token: str = Form(...),
):
    csrf(request, token)
    b = business_for(request, db)
    cleaned_name = name.strip()
    cleaned_welcome = welcome_text.strip()
    if not cleaned_name or len(cleaned_name) > 160 or len(cleaned_welcome) > 600:
        raise HTTPException(400, "Invalid business name or text length")

    cleaned_review = review_url.strip()
    if cleaned_review and not is_valid_https_url(cleaned_review):
        raise HTTPException(400, "Review URL must be a valid HTTPS link")

    phone = twilio_number.strip()
    if phone:
        if not E164.fullmatch(phone):
            raise HTTPException(400, "Invalid sending phone number")
        if SMS_MODE == "live" and phone != TWILIO_NUMBER:
            raise HTTPException(400, "Phone must match the configured, verified Twilio number")
        conflict = db.scalar(
            select(Business.id).where(Business.twilio_number == phone, Business.id != b.id)
        )
        if conflict is not None:
            raise HTTPException(400, "Phone number is already assigned to another business")

    b.name = cleaned_name
    b.review_url = cleaned_review
    b.welcome_text = cleaned_welcome
    b.twilio_number = phone
    b.auto_reply_enabled = auto_reply_enabled == "yes"
    db.commit()
    return redirect("/settings")


@app.post("/demo/missed-call")
def demo_missed_call(
    request: Request,
    db: DbSession,
    phone: str = Form(...),
    token: str = Form(...),
):
    csrf(request, token)
    if SMS_MODE != "demo":
        raise HTTPException(404)
    b = business_for(request, db)
    cleaned_phone = phone.strip()
    if not E164.fullmatch(cleaned_phone):
        raise HTTPException(400, "Use E.164 phone format")
    lead = get_or_create_lead(db, b, cleaned_phone)
    log_message(db, b, lead, "inbound", "Missed call (simulated)", "call", "demo-only")
    if b.auto_reply_enabled and lead.sms_consent and not lead.opted_out:
        send_sms(db, b, lead, b.welcome_text)
    db.commit()
    return redirect(f"/leads/{lead.id}")


@app.post("/demo/inbound")
def demo_inbound(
    request: Request,
    db: DbSession,
    phone: str = Form(...),
    body: str = Form(...),
    token: str = Form(...),
):
    csrf(request, token)
    if SMS_MODE != "demo":
        raise HTTPException(404)
    b = business_for(request, db)
    cleaned_phone = phone.strip()
    if not E164.fullmatch(cleaned_phone):
        raise HTTPException(400, "Invalid phone")
    lead = get_or_create_lead(db, b, cleaned_phone)
    process_inbound_sms(db, b, lead, body[:1600], "")
    db.commit()
    return redirect(f"/leads/{lead.id}")


def process_inbound_sms(
    db: Session,
    b: Business,
    lead: Lead,
    body: str,
    provider_sid: str,
) -> None:
    normalized = body.strip().upper()
    if normalized in OPT_OUT_KEYWORDS:
        lead.opted_out = True
        lead.sms_consent = False
    elif normalized in OPT_IN_KEYWORDS:
        lead.opted_out = False
        # START clears provider opt-out; don't assume consent to unrelated review marketing.
    log_message(db, b, lead, "inbound", body, provider_sid=provider_sid)


@app.post("/webhooks/twilio/voice")
async def twilio_voice(request: Request, db: DbSession):
    form = await parse_twilio_form(request)
    verify_twilio(request, form)
    b = inbound_business(db, form.get("To", ""))
    caller = form.get("From", "").strip()
    sid = form.get("CallSid", "").strip()
    if not E164.fullmatch(caller):
        raise HTTPException(400, "Invalid caller")
    if not sid:
        raise HTTPException(400, "Missing call ID")
    if not record_provider_event_once(db, b.id, sid, "call"):
        return Response(
            '<Response><Say>Please leave a message after the tone.</Say>'
            '<Record maxLength="90" playBeep="true" /></Response>',
            media_type="application/xml",
        )
    lead = get_or_create_lead(db, b, caller)
    log_message(db, b, lead, "inbound", "Call forwarded to Lead Rescue", "call", "received", sid)
    if b.auto_reply_enabled and lead.sms_consent and not lead.opted_out:
        send_sms(db, b, lead, b.welcome_text)
    db.commit()
    return Response(
        '<Response><Say>Sorry we missed your call. Please leave a message after the tone.</Say>'
        '<Record maxLength="90" playBeep="true" /></Response>',
        media_type="application/xml",
    )


@app.post("/webhooks/twilio/sms")
async def twilio_sms(request: Request, db: DbSession):
    form = await parse_twilio_form(request)
    verify_twilio(request, form)
    b = inbound_business(db, form.get("To", ""))
    sender = form.get("From", "").strip()
    body = form.get("Body", "")
    sid = form.get("MessageSid", "").strip()
    if not E164.fullmatch(sender):
        raise HTTPException(400, "Invalid sender")
    if not sid:
        raise HTTPException(400, "Missing message ID")
    if record_provider_event_once(db, b.id, sid, "sms"):
        lead = get_or_create_lead(db, b, sender)
        process_inbound_sms(db, b, lead, body[:1600], sid)
        db.commit()
    return Response("<Response></Response>", media_type="application/xml")
