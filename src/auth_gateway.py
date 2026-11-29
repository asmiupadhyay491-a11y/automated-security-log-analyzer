"""
auth_gateway.py - Flask Authentication Gateway.

Provides real HttpOnly, SameSite=Lax, Secure cookie management for user
registration, login, session checking, and logout.

Operating Architecture:
1. User logs in at http://localhost:5000/login.
2. Flask sets real HTTP response header:
   Set-Cookie: session_token=<token>; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax
3. Browser automatically includes this cookie when visiting Streamlit (http://localhost:8501)
   because both run on the same hostname (localhost) with Path=/.
4. Streamlit reads st.context.cookies["session_token"] and validates the session in SQLite.
"""

from collections import defaultdict
import logging
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from flask import Flask, jsonify, make_response, redirect, render_template_string, request
from werkzeug.middleware.proxy_fix import ProxyFix
from src.auth import (
    SESSION_TTL_SECONDS,
    create_session,
    hash_password,
    revoke_session,
    validate_session,
    verify_password,
)
from src.database import DEFAULT_DB_PATH, create_user, get_backend, get_user_by_username, init_database

logger = logging.getLogger(__name__)


class AuthCodeStore:
    """
    Thread-safe, in-memory store for short-lived, single-use authorization codes.

    Prevents exposing long-lived analyst session tokens in cross-domain redirect URLs.
    Codes are atomically consumed on first exchange and expire after ttl_seconds.
    """

    def __init__(self, ttl_seconds: int = 60):
        self.ttl_seconds = ttl_seconds
        self._codes: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def _purge_expired_locked(self, now_mono: float) -> None:
        expired = [c for c, (_, exp) in self._codes.items() if now_mono > exp]
        for c in expired:
            self._codes.pop(c, None)

    def issue(self, session_token: str) -> str:
        """Issue a cryptographically random, single-use code bound to session_token."""
        code = secrets.token_urlsafe(32)
        now_mono = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now_mono)
            self._codes[code] = (session_token, now_mono + self.ttl_seconds)
        return code

    def exchange(self, code: Optional[str]) -> Optional[str]:
        """Atomically consume a valid, unexpired code and return its session_token."""
        if not code or not isinstance(code, str) or not code.strip():
            return None
        now_mono = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now_mono)
            entry = self._codes.pop(code.strip(), None)
        if not entry:
            return None
        session_token, expires_at = entry
        if now_mono > expires_at:
            return None
        return session_token


class LoginRateLimiter:
    """
    In-memory sliding-window rate limiter for authentication endpoints.
    Protects against brute-force and credential stuffing attacks on /login.

    ARCHITECTURAL ENVIRONMENT SCOPE:
    - Single-Process / Local Demonstration: This in-memory implementation is
      intentionally lightweight and self-contained for local testing and
      demonstration without requiring an external caching daemon.
    - Multi-Worker / Production Deployment Requirement: In a multi-worker production
      environment (e.g. multiple Gunicorn worker processes, Docker replicas, or
      Kubernetes pods), in-memory dictionary state is isolated per process and
      does not persist across restarts. Before public or multi-worker deployment,
      rate limiting MUST be backed by a shared storage layer such as Redis
      (via flask-limiter) or PostgreSQL unlogged tables to ensure unified global
      throttling across all application instances.
    """

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.attempts: dict[str, list[float]] = defaultdict(list)

    def is_rate_limited(self, ip: str) -> tuple[bool, int]:
        """Check if an IP address has exceeded the allowed failed attempts."""
        now = time.time()
        valid = [t for t in self.attempts[ip] if now - t < self.window_seconds]
        self.attempts[ip] = valid

        if len(valid) >= self.max_attempts:
            oldest = valid[0]
            retry_after = max(1, int(self.window_seconds - (now - oldest)))
            return True, retry_after
        return False, 0

    def record_failure(self, ip: str):
        """Record a failed login attempt for a client IP."""
        now = time.time()
        self.attempts[ip] = [t for t in self.attempts[ip] if now - t < self.window_seconds]
        self.attempts[ip].append(now)

    def reset(self, ip: str):
        """Reset failed attempts for a client IP upon successful authentication."""
        if ip in self.attempts:
            del self.attempts[ip]

# Clean, responsive HTML templates for Login & Registration
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }} - Automated Security Log Analyzer</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        .card { background: #1e293b; padding: 2rem; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); width: 100%; max-width: 400px; border: 1px solid #334155; }
        h2 { margin-top: 0; color: #38bdf8; text-align: center; }
        .form-group { margin-bottom: 1.25rem; }
        label { display: block; margin-bottom: 0.5rem; font-size: 0.875rem; color: #cbd5e1; }
        input { width: 100%; padding: 0.75rem; box-sizing: border-box; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 1rem; }
        input:focus { outline: none; border-color: #38bdf8; box-shadow: 0 0 0 2px rgba(56,189,248,0.2); }
        button { width: 100%; padding: 0.75rem; background: #0284c7; color: white; border: none; border-radius: 6px; font-size: 1rem; font-weight: 600; cursor: pointer; transition: background 0.2s; }
        button:hover { background: #0369a1; }
        .error { background: #7f1d1d; color: #fecaca; padding: 0.75rem; border-radius: 6px; margin-bottom: 1rem; font-size: 0.875rem; }
        .footer { margin-top: 1.5rem; text-align: center; font-size: 0.875rem; color: #94a3b8; }
        .footer a { color: #38bdf8; text-decoration: none; }
        .footer a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="card">
        <h2>🛡️ {{ title }}</h2>
        {% if error %}
            <div class="error">{{ error }}</div>
        {% endif %}
        <form method="POST">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required autocomplete="username">
            </div>
            {% if is_register %}
            <div class="form-group">
                <label for="email">Email</label>
                <input type="email" id="email" name="email" required autocomplete="email">
            </div>
            {% endif %}
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required autocomplete="current-password">
            </div>
            <button type="submit">{{ button_text }}</button>
        </form>
        <div class="footer">
            {% if is_register %}
                Already have an account? <a href="/login">Login here</a>
            {% else %}
                Need an analyst account? <a href="/register">Register here</a>
            {% endif %}
        </div>
    </div>
</body>
</html>
"""


def create_auth_app(
    db_path: Optional[Path | str] = None,
    streamlit_url: Optional[str] = None,
    max_login_attempts: int = 5,
    rate_limit_window_seconds: int = 300,
    handoff_secret: Optional[str] = None,
    enable_code_handoff: Optional[bool] = None,
    auth_code_ttl_seconds: int = 60,
) -> Flask:
    """Factory creating the Flask authentication gateway application."""
    init_database(db_path)
    app = Flask(__name__)
    # Trust strictly 1 reverse-proxy hop (Render edge proxy) for real client IP and HTTPS scheme.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=0)

    secret_key = os.getenv("SECRET_KEY")
    if not secret_key:
        secret_key = secrets.token_hex(32)
    app.config["SECRET_KEY"] = secret_key
    app.config["DB_PATH"] = db_path
    resolved_streamlit_url = (streamlit_url or os.getenv("STREAMLIT_URL", "http://localhost:8501")).rstrip("/")
    app.config["STREAMLIT_URL"] = resolved_streamlit_url
    app.config["AUTH_HANDOFF_SECRET"] = handoff_secret

    rate_limiter = LoginRateLimiter(max_attempts=max_login_attempts, window_seconds=rate_limit_window_seconds)
    app.rate_limiter = rate_limiter

    auth_code_store = AuthCodeStore(ttl_seconds=auth_code_ttl_seconds)
    app.auth_code_store = auth_code_store

    def _get_handoff_secret() -> Optional[str]:
        val = app.config.get("AUTH_HANDOFF_SECRET") or os.getenv("AUTH_HANDOFF_SECRET")
        return val.strip() if val and val.strip() else None

    def _should_use_code_handoff() -> bool:
        if enable_code_handoff is not None:
            return enable_code_handoff
        if os.getenv("ENABLE_AUTH_CODE_HANDOFF", "").lower().strip() == "true":
            return True
        target_host = (urlparse(app.config["STREAMLIT_URL"]).hostname or "").lower()
        req_host = (request.host or "").split(":")[0].lower()
        return bool(target_host and req_host and target_host != req_host)

    def _build_dashboard_redirect(raw_token: str) -> str:
        target_url = app.config["STREAMLIT_URL"]
        if _should_use_code_handoff():
            secret = _get_handoff_secret()
            if secret:
                code = auth_code_store.issue(raw_token)
                parsed = urlparse(target_url)
                query_params = dict(parse_qsl(parsed.query))
                query_params["auth_code"] = code
                return urlunparse(parsed._replace(query=urlencode(query_params)))
            logger.warning("[AuthGateway] AUTH_HANDOFF_SECRET is not set; skipping cross-domain auth_code handoff.")
        return target_url

    # Register Live Event Ingestion & Blacklist API
    from src.ingestion_api import ingestion_bp
    ingestion_bp._db_path = db_path
    app.register_blueprint(ingestion_bp)

    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok"}), 200

    @app.route("/")
    def index():
        token = request.cookies.get("session_token")
        user = validate_session(token, app.config["DB_PATH"])
        if user:
            return redirect(_build_dashboard_redirect(token))
        return redirect("/login")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        # If user already has valid session, redirect directly to Streamlit
        token = request.cookies.get("session_token")
        if token and validate_session(token, app.config["DB_PATH"]):
            return redirect(_build_dashboard_redirect(token))

        client_ip = request.remote_addr or "127.0.0.1"

        if request.method == "POST":
            # Rate limiting check: block brute-force attempts before password hashing
            is_limited, retry_after = rate_limiter.is_rate_limited(client_ip)
            if is_limited:
                err_msg = f"Too many failed login attempts. Please try again in {retry_after} seconds."
                if request.is_json:
                    resp = jsonify({"error": "rate_limited", "message": err_msg, "retry_after": retry_after})
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp, 429
                return render_template_string(
                    HTML_TEMPLATE,
                    title="Analyst Login",
                    button_text="Sign In",
                    is_register=False,
                    error=err_msg,
                ), 429

            # Handle both JSON and form data
            data = request.get_json(silent=True) or request.form
            username = data.get("username", "").strip()
            password = data.get("password", "")

            user = get_user_by_username(username, app.config["DB_PATH"])
            if not user or not verify_password(password, user["password_hash"], user["salt"]):
                rate_limiter.record_failure(client_ip)
                if request.is_json:
                    return jsonify({"error": "Invalid username or password"}), 401
                return render_template_string(
                    HTML_TEMPLATE,
                    title="Analyst Login",
                    button_text="Sign In",
                    is_register=False,
                    error="Invalid username or password.",
                ), 401

            # Successful login: reset failed attempts for this client IP
            rate_limiter.reset(client_ip)

            # Valid credentials: issue session token
            raw_token, _ = create_session(user["id"], app.config["DB_PATH"])

            if request.is_json:
                response = make_response(
                    jsonify(
                        {
                            "status": "success",
                            "message": "Login successful",
                            "user": {
                                "id": user["id"],
                                "username": user["username"],
                                "email": user["email"],
                                "role": user["role"],
                            },
                        }
                    )
                )
            else:
                response = make_response(redirect(_build_dashboard_redirect(raw_token)))

            # Set real HttpOnly, SameSite=Lax, Secure cookie
            response.set_cookie(
                "session_token",
                raw_token,
                max_age=SESSION_TTL_SECONDS,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
                path="/",
            )
            return response

        return render_template_string(
            HTML_TEMPLATE,
            title="Analyst Login",
            button_text="Sign In",
            is_register=False,
            error=None,
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form
            username = data.get("username", "").strip()
            email = data.get("email", "").strip()
            password = data.get("password", "")

            if not username or not email or not password:
                error_msg = "Username, email, and password are all required."
                if request.is_json:
                    return jsonify({"error": error_msg}), 400
                return render_template_string(
                    HTML_TEMPLATE,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                ), 400

            if len(password) < 12:
                error_msg = "Password must be at least 12 characters long."
                if request.is_json:
                    return jsonify({"error": error_msg}), 400
                return render_template_string(
                    HTML_TEMPLATE,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                ), 400

            existing = get_user_by_username(username, app.config["DB_PATH"])
            if existing:
                error_msg = f"Username '{username}' is already taken."
                if request.is_json:
                    return jsonify({"error": error_msg}), 409
                return render_template_string(
                    HTML_TEMPLATE,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                ), 409

            pwd_hash, salt = hash_password(password)
            try:
                user_id = create_user(username, email, pwd_hash, salt, db_path=app.config["DB_PATH"])
            except Exception as e:
                error_msg = f"Account creation failed: {str(e)}"
                if request.is_json:
                    return jsonify({"error": error_msg}), 400
                return render_template_string(
                    HTML_TEMPLATE,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                ), 400

            raw_token, _ = create_session(user_id, app.config["DB_PATH"])

            if request.is_json:
                response = make_response(
                    jsonify(
                        {
                            "status": "success",
                            "message": "Account created successfully",
                            "user": {"id": user_id, "username": username, "email": email},
                        }
                    ),
                    201,
                )
            else:
                response = make_response(redirect(_build_dashboard_redirect(raw_token)))

            response.set_cookie(
                "session_token",
                raw_token,
                max_age=SESSION_TTL_SECONDS,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
                path="/",
            )
            return response

        return render_template_string(
            HTML_TEMPLATE,
            title="Register Analyst Account",
            button_text="Create Account",
            is_register=True,
            error=None,
        )

    @app.route("/logout", methods=["GET", "POST"])
    def logout():
        token = request.cookies.get("session_token")
        if token:
            revoke_session(token, app.config["DB_PATH"])

        if request.is_json:
            response = make_response(jsonify({"status": "logged_out"}))
        else:
            response = make_response(redirect("/login"))

        # Clear cookie
        response.set_cookie(
            "session_token",
            "",
            max_age=0,
            expires=0,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )
        return response

    @app.route("/api/session", methods=["GET"])
    def session_status():
        token = request.cookies.get("session_token")
        user = validate_session(token, app.config["DB_PATH"])
        if user:
            return jsonify({"authenticated": True, "user": user})
        return jsonify({"authenticated": False, "user": None}), 401

    @app.route("/api/auth/exchange", methods=["POST"])
    def exchange_auth_code():
        """Exchange a short-lived, single-use authorization code for an analyst session token."""
        configured_secret = _get_handoff_secret()
        if not configured_secret:
            return jsonify(
                {"error": "handoff_not_configured", "message": "Authorization handoff secret is not configured."}
            ), 503

        provided_key = request.headers.get("X-API-Key", "").strip()
        if not provided_key:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                provided_key = auth_header[len("Bearer "):].strip()

        if not provided_key or not secrets.compare_digest(provided_key, configured_secret):
            return jsonify({"error": "unauthorized", "message": "Invalid or missing authorization secret."}), 401

        if not request.is_json:
            return jsonify({"error": "bad_request", "message": "Content-Type must be application/json."}), 400

        payload = request.get_json(silent=True) or {}
        code = payload.get("code")
        if not isinstance(code, str) or not code.strip():
            return jsonify({"error": "validation_error", "message": "Field 'code' is required."}), 400

        session_token = auth_code_store.exchange(code)
        if not session_token:
            return jsonify(
                {"error": "invalid_or_expired_code", "message": "Authorization code is invalid, expired, or already used."}
            ), 401

        # Verify session remains valid and unrevoked before completing exchange
        if not validate_session(session_token, app.config["DB_PATH"]):
            return jsonify({"error": "session_invalid", "message": "Session is expired or revoked."}), 401

        resp = make_response(jsonify({"session_token": session_token}), 200)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        return resp

    return app


if __name__ == "__main__":
    app = create_auth_app()
    port = int(os.getenv("PORT", "5000"))
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower().strip() == "true"
    print(f"Starting Auth Gateway on http://0.0.0.0:{port} ...")
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
