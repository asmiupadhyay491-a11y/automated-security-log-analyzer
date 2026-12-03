"""
demo_website.py - Functional Demo Login Website for Security Event Generation.

A mock external customer portal application (separate from the Security Log Analyzer).
Runs independently on port 5001.

Features:
1. User registration, login, session management, and logout.
2. Secure PBKDF2 password hashing (no plaintext password storage).
3. Automatic dispatch of live authentication events (SUCCESS / FAILURE) to the Analyzer API.
4. Pre-login application-level IP blacklist check (denies access to blocked IPs with 403 Forbidden).
5. Safe client IP handling with optional simulated IP input for brute-force testing.
"""

from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import time
from typing import Any, Optional
from flask import Flask, jsonify, make_response, redirect, render_template_string, request
from itsdangerous import BadSignature, SignatureExpired, TimestampSigner
import requests
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix

from src.auth import hash_password, verify_password

load_dotenv()

logger = logging.getLogger(__name__)

DEFAULT_DEMO_DB = Path("data/demo_portal.db")
DEFAULT_API_URL = os.getenv("ANALYZER_API_URL", "http://localhost:5000")
DEFAULT_API_KEY = (
    os.getenv("DEMO_WEBSITE_API_KEY", "").strip()
    or os.getenv("ANALYZER_INGESTION_KEY", "").strip()
    or "demo_analyzer_secret_key_change_in_prod"
)
DEFAULT_API_CONNECT_TIMEOUT = 5.0
DEFAULT_API_READ_TIMEOUT = 45.0


def _describe_demo_key_metadata(raw_key: Optional[str]) -> dict[str, Any]:
    """Return non-secret structural metadata about the resolved demo API key."""
    if not isinstance(raw_key, str):
        return {
            "key_len": 0,
            "starts_with_slk_live": False,
            "has_surrounding_quotes": False,
        }
    clean = raw_key.strip()
    has_quotes = len(clean) >= 2 and (
        (clean[0] == '"' and clean[-1] == '"') or (clean[0] == "'" and clean[-1] == "'")
    )
    return {
        "key_len": len(clean),
        "starts_with_slk_live": clean.startswith("slk_live_"),
        "has_surrounding_quotes": has_quotes,
    }


def _resolve_demo_api_key(explicit_api_key: Optional[str] = None) -> tuple[str, str]:
    """
    Resolve the ingestion credential for the Demo Website without logging secret values.

    Transition preference:
    1. Explicit api_key passed to create_demo_app().
    2. DEMO_WEBSITE_API_KEY (recommended DB-issued `slk_live_...` key after Phase 6 migration).
    3. ANALYZER_INGESTION_KEY (legacy shared key / updated key).
    4. Local offline fallback default.

    Returns:
        (credential_value, mode_label)
    """
    if explicit_api_key and explicit_api_key.strip():
        clean = explicit_api_key.strip()
        mode = "website_api_key" if clean.startswith("slk_") else "configured_key"
        return clean, mode

    dedicated = os.getenv("DEMO_WEBSITE_API_KEY", "").strip()
    if dedicated:
        return dedicated, "website_api_key"

    legacy = os.getenv("ANALYZER_INGESTION_KEY", "").strip()
    if legacy:
        mode = "website_api_key" if legacy.startswith("slk_") else "legacy_ingestion_key"
        return legacy, mode

    return "demo_analyzer_secret_key_change_in_prod", "default_offline_key"


# ==========================================
# Demo Portal Database Management (SQLite)
# ==========================================

def init_demo_database(db_path: Path | str = DEFAULT_DEMO_DB):
    """Initialize local database for demo website user credentials."""
    target_path = Path(db_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path))
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS demo_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )
    conn.close()


def get_demo_user(username: str, db_path: Path | str = DEFAULT_DEMO_DB) -> Optional[dict]:
    """Retrieve demo user by username."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM demo_users WHERE username = ?;", (username.strip().lower(),))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def create_demo_user(username: str, password_hash: str, salt: str, db_path: Path | str = DEFAULT_DEMO_DB) -> int:
    """Create a new demo user account."""
    conn = sqlite3.connect(str(db_path))
    with conn:
        cur = conn.cursor()
        now = int(datetime.now(timezone.utc).timestamp())
        cur.execute(
            """
            INSERT INTO demo_users (username, password_hash, salt, created_at)
            VALUES (?, ?, ?, ?);
            """,
            (username.strip().lower(), password_hash, salt, now),
        )
        user_id = cur.lastrowid
    conn.close()
    return user_id


# ==========================================
# Event Dispatch & Blacklist Client
# ==========================================

def _get_api_timeout() -> tuple[float, float]:
    """Return (connect_timeout, read_timeout) supporting Render free-tier cold starts."""
    try:
        read_timeout = float(os.getenv("ANALYZER_API_TIMEOUT", str(DEFAULT_API_READ_TIMEOUT)))
    except ValueError:
        read_timeout = DEFAULT_API_READ_TIMEOUT
    return (DEFAULT_API_CONNECT_TIMEOUT, max(1.0, read_timeout))


def _request_with_cold_start_retry(
    method: str,
    url: str,
    *,
    retry_delay: float = 1.5,
    **kwargs,
) -> requests.Response:
    """Send an HTTP request with one retry on Render cold-start ReadTimeout or 502/503/504."""
    kwargs.setdefault("timeout", _get_api_timeout())
    caller = requests.get if method.upper() == "GET" else requests.post
    try:
        resp = caller(url, **kwargs)
    except requests.exceptions.ReadTimeout:
        time.sleep(retry_delay)
        resp = caller(url, **kwargs)

    if resp.status_code in (502, 503, 504):
        time.sleep(retry_delay)
        resp = caller(url, **kwargs)
    return resp


def check_ip_blacklisted(ip: str, api_url: str = DEFAULT_API_URL, api_key: str = DEFAULT_API_KEY) -> tuple[bool, str]:
    """
    Query the Analyzer API to check whether an IP is currently blacklisted.
    Returns (is_blocked, reason).
    """
    try:
        resp = _request_with_cold_start_retry(
            "GET",
            f"{api_url.rstrip('/')}/api/blacklist/check",
            params={"ip": ip},
            headers={"X-API-Key": api_key},
        )
        if resp.status_code == 200:
            data = resp.json()
            is_blocked = bool(data.get("blocked", False))
            details = data.get("details") or {}
            reason = details.get("reason", "Suspicious authentication activity") if is_blocked else ""
            return is_blocked, reason
    except Exception as e:
        # If analyzer is sleeping or offline, log sanitized notice without blocking portal UI
        logger.warning("[DEMO] Blacklist check unavailable (%s)", type(e).__name__)
    return False, ""


def dispatch_auth_event(
    source_ip: str,
    username: str,
    status: str,
    event_type: str = "LOGIN",
    api_url: str = DEFAULT_API_URL,
    api_key: str = DEFAULT_API_KEY,
    metadata: Optional[dict] = None,
) -> bool:
    """
    Send an authentication event to the Analyzer Ingestion API.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    payload = {
        "timestamp": ts,
        "source_ip": source_ip,
        "username": username,
        "event_type": event_type,
        "status": status,
        "metadata": metadata or {"app": "demo_login_website"},
    }

    try:
        resp = _request_with_cold_start_retry(
            "POST",
            f"{api_url.rstrip('/')}/api/events/ingest",
            json=payload,
            headers={"X-API-Key": api_key, "Content-Type": "application/json"},
        )
        if resp.status_code == 201:
            print(f"[DEMO] Dispatched {status} {event_type} event for '{username}' from {source_ip}")
            return True
        else:
            print(f"[DEMO] Event API returned status {resp.status_code}")
    except Exception as e:
        logger.warning("[DEMO] Event dispatch failed (%s)", type(e).__name__)
    return False


# ==========================================
# UI Template
# ==========================================

DEMO_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} - Acme Demo Portal</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #090d16; color: #f1f5f9; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1rem; box-sizing: border-box; }
        .card { background: #131b2e; padding: 2.25rem; border-radius: 12px; box-shadow: 0 15px 35px rgba(0,0,0,0.6); width: 100%; max-width: 440px; border: 1px solid #1e293b; }
        .logo { text-align: center; font-size: 2.5rem; margin-bottom: 0.5rem; }
        h2 { margin: 0 0 0.5rem 0; color: #38bdf8; text-align: center; font-size: 1.5rem; }
        .subtitle { text-align: center; color: #94a3b8; font-size: 0.875rem; margin-bottom: 1.5rem; }
        .alert-box { padding: 0.85rem; border-radius: 8px; margin-bottom: 1.25rem; font-size: 0.875rem; line-height: 1.4; }
        .alert-error { background: #450a0a; color: #fecaca; border: 1px solid #7f1d1d; }
        .alert-success { background: #052e16; color: #bbf7d0; border: 1px solid #14532d; }
        .alert-blocked { background: #581c87; color: #f3e8ff; border: 1px solid #7e22ce; }
        .form-group { margin-bottom: 1.15rem; }
        label { display: block; margin-bottom: 0.4rem; font-size: 0.875rem; color: #cbd5e1; font-weight: 500; }
        input { width: 100%; padding: 0.75rem; box-sizing: border-box; border-radius: 6px; border: 1px solid #334155; background: #0b1120; color: #f8fafc; font-size: 0.95rem; }
        input:focus { outline: none; border-color: #38bdf8; box-shadow: 0 0 0 2px rgba(56,189,248,0.25); }
        .btn-submit { width: 100%; padding: 0.85rem; background: #0284c7; color: white; border: none; border-radius: 6px; font-size: 1rem; font-weight: 600; cursor: pointer; transition: background 0.2s; margin-top: 0.5rem; }
        .btn-submit:hover { background: #0369a1; }
        .btn-secondary { background: #334155; }
        .btn-secondary:hover { background: #475569; }
        .footer { margin-top: 1.5rem; text-align: center; font-size: 0.875rem; color: #94a3b8; }
        .footer a { color: #38bdf8; text-decoration: none; font-weight: 500; }
        .footer a:hover { text-decoration: underline; }
        .ip-simulation { background: #0b1120; padding: 0.85rem; border-radius: 8px; border: 1px dashed #334155; margin-bottom: 1.25rem; }
        .ip-simulation label { color: #f59e0b; font-size: 0.8rem; margin-bottom: 0.25rem; }
        .badge { display: inline-block; padding: 0.25rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; background: #1e293b; color: #94a3b8; }
        .btn-quick-ip { font-size: 0.75rem; padding: 0.25rem 0.5rem; background: #1e293b; color: #38bdf8; border: 1px solid #334155; border-radius: 4px; cursor: pointer; margin-right: 0.25rem; margin-top: 0.35rem; }
        .btn-quick-ip:hover { background: #334155; }
    </style>
</head>
<body>
    <div class="card">
        <div class="logo">🌐</div>
        <h2>{{ title }}</h2>
        <div class="subtitle">Mock Target Application & Live Event Generator</div>

        {% if error %}
            <div class="alert-box alert-error">⚠️ {{ error }}</div>
        {% endif %}
        {% if success %}
            <div class="alert-box alert-success">✅ {{ success }}</div>
        {% endif %}
        {% if blocked_info %}
            <div class="alert-box alert-blocked">
                🚫 <strong>Access Denied (Application Blacklist)</strong><br>
                Your IP address (<code>{{ client_ip }}</code>) has been temporarily blacklisted by the Security Analyzer.<br>
                <em>Reason: {{ blocked_info }}</em>
            </div>
            <div class="ip-simulation">
                <label style="color: #f59e0b; font-size: 0.8rem; display: block; margin-bottom: 0.4rem;">🔄 Switch Simulated IP (Demo Environment):</label>
                <a href="{{ '/register' if is_register else '/login' }}?simulated_ip=127.0.0.1" class="btn-quick-ip" style="display: inline-block; text-decoration: none; padding: 0.35rem 0.6rem;">Normal (127.0.0.1)</a>
                <a href="{{ '/register' if is_register else '/login' }}?simulated_ip=203.0.113.10" class="btn-quick-ip" style="display: inline-block; text-decoration: none; padding: 0.35rem 0.6rem;">Attacker 2 (203.0.113.10)</a>
                <a href="{{ '/register' if is_register else '/login' }}?simulated_ip=198.51.100.45" class="btn-quick-ip" style="display: inline-block; text-decoration: none; padding: 0.35rem 0.6rem;">Attacker 1 (198.51.100.45)</a>
            </div>
        {% endif %}

        {% if not blocked_info %}
        <form method="POST" action="{{ '/register' if is_register else '/login' }}">
            <!-- Simulated IP Control for Brute-Force Testing -->
            <div class="ip-simulation">
                <label for="simulated_ip">📡 Client Source IP (For Attack Simulation):</label>
                <input type="text" id="simulated_ip" name="simulated_ip" value="{{ client_ip }}" placeholder="e.g., 198.51.100.45">
                <div style="margin-top: 0.4rem;">
                    <span style="font-size: 0.75rem; color: #64748b;">Presets:</span>
                    <button type="button" class="btn-quick-ip" onclick="document.getElementById('simulated_ip').value='127.0.0.1'">Normal (127.0.0.1)</button>
                    <button type="button" class="btn-quick-ip" onclick="document.getElementById('simulated_ip').value='198.51.100.45'">Attacker 1 (198.51.100.45)</button>
                    <button type="button" class="btn-quick-ip" onclick="document.getElementById('simulated_ip').value='203.0.113.10'">Attacker 2 (203.0.113.10)</button>
                </div>
            </div>

            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required autocomplete="username" autofocus>
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required autocomplete="current-password">
            </div>

            <button type="submit" class="btn-submit">{{ button_text }}</button>
        </form>
        {% endif %}

        <div class="footer">
            {% if is_register %}
                Already registered? <a href="/login">Sign in here</a>
            {% else %}
                Need a demo account? <a href="/register">Register here</a>
            {% endif %}
            <div style="margin-top: 1rem;">
                <span class="badge">Analyzer API: {{ api_status }}</span>
            </div>
        </div>
    </div>
</body>
</html>
"""

PORTAL_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Customer Dashboard - Acme Demo Portal</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #090d16; color: #f1f5f9; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1rem; }
        .card { background: #131b2e; padding: 2.5rem; border-radius: 12px; box-shadow: 0 15px 35px rgba(0,0,0,0.6); width: 100%; max-width: 500px; border: 1px solid #1e293b; text-align: center; }
        .avatar { width: 72px; height: 72px; border-radius: 50%; background: #0284c7; color: white; display: flex; align-items: center; justify-content: center; font-size: 2rem; margin: 0 auto 1rem auto; font-weight: bold; }
        h2 { margin: 0 0 0.5rem 0; color: #38bdf8; }
        .status-badge { display: inline-block; padding: 0.35rem 0.8rem; background: #052e16; color: #86efac; border-radius: 20px; font-size: 0.875rem; font-weight: 600; margin-bottom: 1.5rem; border: 1px solid #14532d; }
        .details-box { background: #0b1120; border-radius: 8px; padding: 1.25rem; margin-bottom: 1.5rem; text-align: left; border: 1px solid #1e293b; }
        .details-row { display: flex; justify-content: space-between; padding: 0.4rem 0; font-size: 0.875rem; border-bottom: 1px solid #1e293b; }
        .details-row:last-child { border-bottom: none; }
        .details-label { color: #94a3b8; }
        .btn-logout { display: block; width: 100%; padding: 0.85rem; background: #dc2626; color: white; border: none; border-radius: 6px; font-size: 1rem; font-weight: 600; cursor: pointer; text-decoration: none; box-sizing: border-box; }
        .btn-logout:hover { background: #b91c1c; }
    </style>
</head>
<body>
    <div class="card">
        <div class="avatar">{{ username[0]|upper }}</div>
        <h2>Welcome, {{ username }}!</h2>
        <div class="status-badge">🟢 Authenticated Session Active</div>

        <div class="details-box">
            <div class="details-row"><span class="details-label">User Account:</span><strong>{{ username }}</strong></div>
            <div class="details-row"><span class="details-label">Application:</span><span>Acme Customer Portal</span></div>
            <div class="details-row"><span class="details-label">Authentication:</span><span>PBKDF2-SHA256 (100k)</span></div>
            <div class="details-row"><span class="details-label">Logged Event:</span><span style="color: #4ade80;">LOGIN (SUCCESS)</span></div>
        </div>

        <a href="/logout" class="btn-logout">🚪 Sign Out</a>
    </div>
</body>
</html>
"""


# ==========================================
# Demo Application Factory
# ==========================================

def create_demo_app(
    db_path: Path | str = DEFAULT_DEMO_DB,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
) -> Flask:
    """Factory creating the Demo Login Website Flask application."""
    init_demo_database(db_path)

    app = Flask(__name__)
    # Trust strictly 1 reverse-proxy hop (Render edge proxy) for real client IP and HTTPS scheme.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=0)

    # Strictly keep DEMO_SECRET_KEY independent from the analyst gateway's SECRET_KEY
    demo_secret = os.getenv("DEMO_SECRET_KEY")
    if not demo_secret:
        demo_secret = secrets.token_hex(32)
    app.config["SECRET_KEY"] = demo_secret
    app.config["DEMO_DB"] = db_path
    app.config["API_URL"] = (api_url or os.getenv("ANALYZER_API_URL", DEFAULT_API_URL)).rstrip("/")
    resolved_api_key, auth_mode = _resolve_demo_api_key(api_key)
    app.config["API_KEY"] = resolved_api_key
    app.config["API_KEY_MODE"] = auth_mode
    key_meta = _describe_demo_key_metadata(resolved_api_key)
    logger.warning(
        "[DEMO] Startup API auth selection: mode=%s, demo_website_api_key_set=%s, "
        "analyzer_ingestion_key_set=%s, key_len=%d, starts_with_slk_live=%s, has_surrounding_quotes=%s",
        auth_mode,
        bool(os.getenv("DEMO_WEBSITE_API_KEY", "").strip()),
        bool(os.getenv("ANALYZER_INGESTION_KEY", "").strip()),
        key_meta["key_len"],
        key_meta["starts_with_slk_live"],
        key_meta["has_surrounding_quotes"],
    )

    def _get_authenticated_demo_user() -> Optional[str]:
        raw_cookie = request.cookies.get("demo_user")
        if not raw_cookie:
            return None
        try:
            signer = TimestampSigner(app.config["SECRET_KEY"])
            username = signer.unsign(raw_cookie, max_age=86400).decode("utf-8")
            return username
        except (BadSignature, SignatureExpired):
            return None

    def _get_client_ip() -> str:
        # Educational / Demo Environment Attack Simulation:
        # In this demonstration portal, client source IP can be simulated via form presets,
        # query parameters, or 'X-Simulated-IP' headers for testing brute-force detections.
        # (In production environments, IP is strictly resolved from trusted reverse proxy
        # headers or request.remote_addr, never untrusted client payloads).
        simulated = request.form.get("simulated_ip") if request.method == "POST" else None
        if not simulated:
            simulated = request.args.get("simulated_ip")
        if not simulated:
            simulated = request.headers.get("X-Simulated-IP")
        if simulated and simulated.strip():
            return simulated.strip()
        return request.remote_addr or "127.0.0.1"

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok"}), 200

    @app.route("/")
    def index():
        session_user = _get_authenticated_demo_user()
        if session_user:
            return redirect("/portal")
        return redirect("/login")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        session_user = _get_authenticated_demo_user()
        if session_user:
            return redirect("/portal")

        client_ip = _get_client_ip()

        # Step 1: Pre-login application-level IP Blacklist Check
        is_blocked, block_reason = check_ip_blacklisted(
            client_ip,
            api_url=app.config["API_URL"],
            api_key=app.config["API_KEY"],
        )
        if is_blocked:
            # Reject immediately with 403 Forbidden
            return render_template_string(
                DEMO_HTML,
                title="Customer Portal Login",
                button_text="Sign In",
                is_register=False,
                client_ip=client_ip,
                blocked_info=block_reason,
                api_status="Connected",
                error=None,
                success=None,
            ), 403

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            user = get_demo_user(username, db_path=app.config["DEMO_DB"])
            if user and verify_password(password, user["password_hash"], user["salt"]):
                # Success: dispatch live SUCCESS event to Analyzer API
                dispatch_auth_event(
                    source_ip=client_ip,
                    username=username,
                    status="SUCCESS",
                    event_type="LOGIN",
                    api_url=app.config["API_URL"],
                    api_key=app.config["API_KEY"],
                )
                signer = TimestampSigner(app.config["SECRET_KEY"])
                signed_user = signer.sign(username).decode("utf-8")
                resp = make_response(redirect("/portal"))
                resp.set_cookie(
                    "demo_user",
                    signed_user,
                    max_age=86400,
                    httponly=True,
                    samesite="Lax",
                    secure=request.is_secure,
                    path="/",
                )
                return resp
            else:
                # Failure: dispatch live FAILURE event to Analyzer API
                dispatch_auth_event(
                    source_ip=client_ip,
                    username=username if username else "unknown",
                    status="FAILURE",
                    event_type="LOGIN",
                    api_url=app.config["API_URL"],
                    api_key=app.config["API_KEY"],
                )
                return render_template_string(
                    DEMO_HTML,
                    title="Customer Portal Login",
                    button_text="Sign In",
                    is_register=False,
                    client_ip=client_ip,
                    blocked_info=None,
                    api_status="Connected",
                    error="Invalid username or password.",
                    success=None,
                ), 401

        reg_success = "Account created successfully! Please sign in." if request.args.get("registered") == "true" else None
        return render_template_string(
            DEMO_HTML,
            title="Customer Portal Login",
            button_text="Sign In",
            is_register=False,
            client_ip=client_ip,
            blocked_info=None,
            api_status="Connected",
            error=None,
            success=reg_success,
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        client_ip = _get_client_ip()

        # Step 1: Pre-registration application-level IP Blacklist Check
        is_blocked, block_reason = check_ip_blacklisted(
            client_ip,
            api_url=app.config["API_URL"],
            api_key=app.config["API_KEY"],
        )
        if is_blocked:
            return render_template_string(
                DEMO_HTML,
                title="Create Customer Account",
                button_text="Register Account",
                is_register=True,
                client_ip=client_ip,
                blocked_info=block_reason,
                api_status="Connected",
                error=None,
                success=None,
            ), 403

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                return render_template_string(
                    DEMO_HTML,
                    title="Create Customer Account",
                    button_text="Register Account",
                    is_register=True,
                    client_ip=client_ip,
                    blocked_info=None,
                    api_status="Connected",
                    error="Username and password are required.",
                    success=None,
                ), 400

            existing = get_demo_user(username, db_path=app.config["DEMO_DB"])
            if existing:
                return render_template_string(
                    DEMO_HTML,
                    title="Create Customer Account",
                    button_text="Register Account",
                    is_register=True,
                    client_ip=client_ip,
                    blocked_info=None,
                    api_status="Connected",
                    error=f"Username '{username}' is already registered.",
                    success=None,
                ), 409

            pwd_hash, salt = hash_password(password)
            create_demo_user(username, pwd_hash, salt, db_path=app.config["DEMO_DB"])

            # Dispatch registration event to analyzer
            dispatch_auth_event(
                source_ip=client_ip,
                username=username,
                status="SUCCESS",
                event_type="REGISTRATION",
                api_url=app.config["API_URL"],
                api_key=app.config["API_KEY"],
            )

            return redirect("/login?registered=true")

        return render_template_string(
            DEMO_HTML,
            title="Create Customer Account",
            button_text="Register Account",
            is_register=True,
            client_ip=client_ip,
            blocked_info=None,
            api_status="Connected",
            error=None,
            success=None,
        )

    @app.route("/portal")
    def portal():
        username = _get_authenticated_demo_user()
        if not username:
            return redirect("/login")
        return render_template_string(PORTAL_HTML, username=username)

    @app.route("/logout")
    def logout():
        username = _get_authenticated_demo_user() or "unknown"
        client_ip = _get_client_ip()

        # Dispatch logout event
        dispatch_auth_event(
            source_ip=client_ip,
            username=username,
            status="SUCCESS",
            event_type="LOGOUT",
            api_url=app.config["API_URL"],
            api_key=app.config["API_KEY"],
        )

        resp = make_response(redirect("/login"))
        resp.set_cookie(
            "demo_user",
            "",
            max_age=0,
            expires=0,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )
        return resp

    return app
