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
import hashlib
import logging
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from flask import Flask, jsonify, make_response, redirect, render_template_string, request
from itsdangerous import BadSignature, SignatureExpired, TimestampSigner
from werkzeug.middleware.proxy_fix import ProxyFix
from src.auth import (
    SESSION_TTL_SECONDS,
    create_session,
    hash_password,
    revoke_session,
    validate_session,
    verify_password,
)
from src.database import (
    DEFAULT_DB_PATH,
    create_user,
    get_backend,
    get_user_by_username,
    init_database,
    sanitize_db_error,
)
from src.tenants import (
    add_company_member,
    get_user_company_membership,
    get_website_for_company,
    issue_website_api_key,
    list_company_members,
    list_company_websites,
    list_user_companies,
    list_website_api_keys,
    register_company_and_owner,
    register_website,
    remove_company_member,
    require_company_role,
    revoke_website_api_key,
    rotate_website_api_key,
    set_website_status,
    update_company_member_role,
    update_website_details,
)

logger = logging.getLogger(__name__)
ACTIVE_COMPANY_COOKIE = "active_company_ctx"
CSRF_COOKIE_NAME = "sec_csrf_token"
CSRF_EXEMPT_PATHS = frozenset({"/api/events/ingest", "/api/auth/exchange"})
CSRF_FORM_PATHS = frozenset({"/login", "/register", "/register-company", "/logout"})
BLOCKED_API_CONTENT_TYPES = frozenset(
    {"application/x-www-form-urlencoded", "multipart/form-data", "text/plain"}
)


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
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            {% if is_company_register %}
            <div class="form-group">
                <label for="company_name">Company Name</label>
                <input type="text" id="company_name" name="company_name" required>
            </div>
            <div class="form-group">
                <label for="company_slug">Company Slug (Optional)</label>
                <input type="text" id="company_slug" name="company_slug" placeholder="e.g. acme-security">
            </div>
            {% endif %}
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required autocomplete="username">
            </div>
            {% if is_register or is_company_register %}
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
            {% if is_company_register %}
                Already have an account? <a href="/login">Login here</a>
            {% elif is_register %}
                Already have an account? <a href="/login">Login here</a><br>
                Setting up an organization? <a href="/register-company">Register a Company</a>
            {% else %}
                Need an analyst account? <a href="/register">Register here</a><br>
                Registering a new company? <a href="/register-company">Create Company Account</a>
            {% endif %}
        </div>
    </div>
</body>
</html>
"""

LOGOUT_HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Confirm Sign Out - Automated Security Log Analyzer</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        .card { background: #1e293b; padding: 2rem; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); width: 100%; max-width: 400px; border: 1px solid #334155; text-align: center; }
        h2 { margin-top: 0; color: #38bdf8; }
        p { color: #cbd5e1; font-size: 0.95rem; margin-bottom: 1.5rem; }
        button { width: 100%; padding: 0.75rem; background: #dc2626; color: white; border: none; border-radius: 6px; font-size: 1rem; font-weight: 600; cursor: pointer; }
        button:hover { background: #b91c1c; }
        .footer { margin-top: 1.25rem; font-size: 0.875rem; }
        .footer a { color: #38bdf8; text-decoration: none; }
    </style>
</head>
<body>
    <div class="card">
        <h2>🛡️ Sign Out</h2>
        <p>Confirm signing out of your analyst gateway session.</p>
        <form method="POST" action="/logout">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <button type="submit">Confirm Sign Out</button>
        </form>
        <div class="footer">
            <a href="{{ dashboard_url }}">Return to Dashboard</a>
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

    def _session_hash_prefix(raw_token: str) -> str:
        return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()[:16]

    def _company_signer() -> TimestampSigner:
        return TimestampSigner(app.config["SECRET_KEY"], salt="sec-active-company-v1")

    def _sign_company_cookie(raw_token: str, user_id: int, company_id: int) -> str:
        payload = f"{int(user_id)}:{_session_hash_prefix(raw_token)}:{int(company_id)}"
        return _company_signer().sign(payload).decode("utf-8")

    def _read_signed_company_cookie(raw_token: Optional[str], user_id: int) -> Optional[int]:
        signed = request.cookies.get(ACTIVE_COMPANY_COOKIE)
        if not signed or not raw_token:
            return None
        try:
            unsigned = _company_signer().unsign(signed, max_age=SESSION_TTL_SECONDS).decode("utf-8")
            uid_part, hash_part, cid_part = unsigned.split(":", 2)
            if int(uid_part) != int(user_id):
                return None
            if not secrets.compare_digest(hash_part, _session_hash_prefix(raw_token)):
                return None
            return int(cid_part)
        except (BadSignature, SignatureExpired, ValueError):
            return None

    def _set_auth_cookies(
        response,
        raw_token: str,
        user_id: Optional[int] = None,
        company_id: Optional[int] = None,
    ) -> None:
        response.set_cookie(
            "session_token",
            raw_token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="Lax",
            secure=request.is_secure,
            path="/",
        )
        if user_id is not None and company_id is not None:
            response.set_cookie(
                ACTIVE_COMPANY_COOKIE,
                _sign_company_cookie(raw_token, user_id, company_id),
                max_age=SESSION_TTL_SECONDS,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
                path="/",
            )
        else:
            response.set_cookie(
                ACTIVE_COMPANY_COOKIE,
                "",
                max_age=0,
                expires=0,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
                path="/",
            )

    def _clear_auth_cookies(response) -> None:
        for cookie_name in ("session_token", ACTIVE_COMPANY_COOKIE, CSRF_COOKIE_NAME):
            response.set_cookie(
                cookie_name,
                "",
                max_age=0,
                expires=0,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
                path="/",
            )

    def _csrf_cookie_signer() -> TimestampSigner:
        return TimestampSigner(app.config["SECRET_KEY"], salt="sec-csrf-cookie-v1")

    def _csrf_token_signer() -> TimestampSigner:
        return TimestampSigner(app.config["SECRET_KEY"], salt="sec-csrf-token-v1")

    def _read_csrf_cookie_nonce() -> Optional[str]:
        signed_cookie = request.cookies.get(CSRF_COOKIE_NAME)
        if not signed_cookie:
            return None
        try:
            nonce = _csrf_cookie_signer().unsign(signed_cookie, max_age=SESSION_TTL_SECONDS).decode("utf-8")
            return nonce.strip() or None
        except (BadSignature, SignatureExpired, ValueError):
            return None

    def _ensure_csrf_context() -> tuple[str, Optional[str]]:
        nonce = _read_csrf_cookie_nonce()
        cookie_val: Optional[str] = None
        if not nonce:
            nonce = secrets.token_urlsafe(24)
            cookie_val = _csrf_cookie_signer().sign(nonce).decode("utf-8")
        token = _csrf_token_signer().sign(nonce).decode("utf-8")
        return token, cookie_val

    def _set_csrf_cookie(response, cookie_val: Optional[str]) -> None:
        if cookie_val:
            response.set_cookie(
                CSRF_COOKIE_NAME,
                cookie_val,
                max_age=SESSION_TTL_SECONDS,
                httponly=True,
                samesite="Lax",
                secure=request.is_secure,
                path="/",
            )

    def _validate_csrf_token(submitted_token: Optional[str]) -> bool:
        cookie_nonce = _read_csrf_cookie_nonce()
        if not cookie_nonce or not submitted_token or not isinstance(submitted_token, str):
            return False
        try:
            token_nonce = _csrf_token_signer().unsign(submitted_token.strip(), max_age=SESSION_TTL_SECONDS).decode("utf-8")
        except (BadSignature, SignatureExpired, ValueError):
            return False
        return secrets.compare_digest(cookie_nonce, token_nonce)

    def _check_same_origin_headers() -> Optional[str]:
        sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
            return "Cross-site request blocked by Fetch Metadata policy."

        expected_host = (request.host or "").split(",")[0].strip().lower()
        origin = (request.headers.get("Origin") or "").strip()
        if origin:
            if origin.lower() == "null" or (urlparse(origin).netloc or "").lower() != expected_host:
                return "Cross-origin request rejected."
        else:
            referer = (request.headers.get("Referer") or "").strip()
            if referer and (urlparse(referer).netloc or "").lower() != expected_host:
                return "Cross-origin referer rejected."
        return None

    def _render_auth_form(
        status_code: int = 200,
        *,
        title: str,
        button_text: str,
        is_register: bool = False,
        is_company_register: bool = False,
        error: Optional[str] = None,
    ):
        csrf_token, new_cookie = _ensure_csrf_context()
        resp = make_response(
            render_template_string(
                HTML_TEMPLATE,
                title=title,
                button_text=button_text,
                is_register=is_register,
                is_company_register=is_company_register,
                error=error,
                csrf_token=csrf_token,
            ),
            status_code,
        )
        _set_csrf_cookie(resp, new_cookie)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def _csrf_error_response(message: str):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"error": "csrf_failed", "message": message}), 403
        return _render_auth_form(
            403,
            title="Security Check Failed",
            button_text="Sign In",
            is_register=False,
            is_company_register=False,
            error=message,
        )

    def _classify_registration_error(exc: Exception) -> tuple[str, int]:
        """Sanitize registration failures so internal SQL/database details are never returned."""
        if isinstance(exc, PermissionError):
            return "Registration denied by security policy.", 403
        sanitized = sanitize_db_error(exc)
        lowered = sanitized.lower()
        if "identical" in lowered:
            return "Username and email cannot be identical.", 400
        if any(tok in lowered for tok in ("already", "unique", "duplicate", "conflict", "in use")):
            return "Username, email, or organization identifier is already registered.", 409
        if isinstance(exc, ValueError):
            return sanitized, 400
        logger.error("[AuthGateway] Registration failed: %s", sanitized)
        return "Unable to complete account registration at this time. Please try again later.", 500

    @app.before_request
    def _enforce_csrf_protection():
        """Enforce CSRF token and Same-Origin / Fetch-Metadata protections on state changes."""
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        if request.path in CSRF_EXEMPT_PATHS:
            return None

        origin_err = _check_same_origin_headers()
        if origin_err:
            return _csrf_error_response(origin_err)

        has_browser_headers = any(request.headers.get(h) for h in ("Origin", "Referer", "Sec-Fetch-Site"))
        has_csrf_cookie = CSRF_COOKIE_NAME in request.cookies

        if request.path in CSRF_FORM_PATHS:
            if not request.is_json:
                submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
                if not _validate_csrf_token(submitted):
                    return _csrf_error_response("Invalid or missing CSRF token. Please reload the page and try again.")
                return None

            # JSON requests to /login, /register, /register-company, /logout with browser headers/cookie
            if has_browser_headers or has_csrf_cookie:
                payload = request.get_json(silent=True)
                payload_token = payload.get("csrf_token") if isinstance(payload, dict) else None
                submitted = request.headers.get("X-CSRF-Token") or payload_token
                if not _validate_csrf_token(submitted):
                    return _csrf_error_response("Invalid or missing CSRF token.")
            return None

        if request.path.startswith("/api/"):
            mimetype = (request.mimetype or "").strip().lower()
            if mimetype in BLOCKED_API_CONTENT_TYPES:
                return jsonify(
                    {
                        "error": "csrf_failed",
                        "message": "Form-encoded requests are not accepted on JSON API endpoints.",
                    }
                ), 403

            if has_browser_headers or has_csrf_cookie:
                payload = request.get_json(silent=True) if request.is_json else None
                payload_token = payload.get("csrf_token") if isinstance(payload, dict) else None
                submitted = request.headers.get("X-CSRF-Token") or payload_token
                if not _validate_csrf_token(submitted):
                    return jsonify(
                        {"error": "csrf_failed", "message": "Missing or invalid X-CSRF-Token."}
                    ), 403

        return None

    def _resolve_authenticated_context() -> tuple[Optional[dict[str, Any]], list[dict[str, Any]], Optional[dict[str, Any]], Optional[str]]:
        token = request.cookies.get("session_token")
        user = validate_session(token, app.config["DB_PATH"])
        if not user:
            return None, [], None, None

        signed_cid = _read_signed_company_cookie(token, user["id"])
        lookup_cid = signed_cid if signed_cid is not None else user.get("company_id")
        memberships = list_user_companies(
            user["id"],
            db_path=app.config["DB_PATH"],
            active_company_id=lookup_cid,
        )

        active_company: Optional[dict[str, Any]] = None
        if signed_cid is not None:
            for item in memberships:
                if int(item["company_id"]) == int(signed_cid):
                    active_company = item
                    break
            if active_company is None:
                verified = get_user_company_membership(user["id"], signed_cid, db_path=app.config["DB_PATH"])
                if verified:
                    active_company = {
                        "company_id": verified["company_id"],
                        "name": verified["company_name"],
                        "slug": verified["company_slug"],
                        "status": verified["company_status"],
                        "role": verified["role"],
                    }

        if active_company is None and memberships:
            active_company = memberships[0]
        elif active_company is None and user.get("company_id") is not None:
            active_company = {
                "company_id": user["company_id"],
                "name": user.get("company_name"),
                "slug": user.get("company_slug"),
                "status": "active",
                "role": user.get("company_role"),
            }

        if active_company is not None:
            user["company_id"] = active_company["company_id"]
            user["company_name"] = active_company.get("name")
            user["company_slug"] = active_company.get("slug")
            user["company_role"] = active_company.get("role")

        return user, memberships, active_company, token

    def _tenant_error_response(exc: Exception):
        if isinstance(exc, PermissionError):
            return jsonify({"error": "forbidden", "message": str(exc)}), 403
        if isinstance(exc, NotImplementedError):
            return jsonify({"error": "migration_rpc_required", "message": str(exc)}), 501
        if isinstance(exc, ValueError):
            msg = str(exc)
            lowered = msg.lower()
            if "not found" in lowered or "not a member" in lowered:
                return jsonify({"error": "not_found", "message": msg}), 404
            if "already" in lowered or "conflict" in lowered or "in use" in lowered:
                return jsonify({"error": "conflict", "message": msg}), 409
            return jsonify({"error": "validation_error", "message": msg}), 400
        logger.error("[AuthGateway] Unexpected tenant error: %s", sanitize_db_error(exc))
        return jsonify({"error": "internal_error", "message": "An unexpected internal error occurred."}), 500

    def _resolve_target_company_id(
        user: dict[str, Any],
        active_company: Optional[dict[str, Any]],
        explicit_company_id: Any = None,
    ) -> int:
        if explicit_company_id is not None and str(explicit_company_id).strip() != "":
            try:
                cid = int(explicit_company_id)
            except (TypeError, ValueError) as e:
                raise ValueError("Invalid 'company_id' value.") from e
            require_company_role(user["id"], cid, db_path=app.config["DB_PATH"])
            return cid
        if active_company and active_company.get("company_id") is not None:
            cid = int(active_company["company_id"])
            require_company_role(user["id"], cid, db_path=app.config["DB_PATH"])
            return cid
        raise PermissionError("No accessible active company context is associated with this account.")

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
                return _render_auth_form(
                    429,
                    title="Analyst Login",
                    button_text="Sign In",
                    error=err_msg,
                )

            # Handle both JSON and form data
            data = request.get_json(silent=True) or request.form
            username = data.get("username", "").strip()
            password = data.get("password", "")

            user = get_user_by_username(username, app.config["DB_PATH"])
            if not user or not verify_password(password, user["password_hash"], user["salt"]):
                rate_limiter.record_failure(client_ip)
                if request.is_json:
                    return jsonify({"error": "Invalid username or password"}), 401
                return _render_auth_form(
                    401,
                    title="Analyst Login",
                    button_text="Sign In",
                    error="Invalid username or password.",
                )

            # Successful login: reset failed attempts for this client IP
            rate_limiter.reset(client_ip)

            # Valid credentials: issue session token & resolve default company context
            raw_token, _ = create_session(user["id"], app.config["DB_PATH"])
            session_info = validate_session(raw_token, app.config["DB_PATH"])
            default_company_id = session_info.get("company_id") if session_info else None
            memberships = list_user_companies(
                user["id"],
                db_path=app.config["DB_PATH"],
                active_company_id=default_company_id,
            )
            active_company = memberships[0] if memberships else None
            resolved_cid = active_company["company_id"] if active_company else default_company_id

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
                                "company_id": resolved_cid,
                                "company_role": (active_company or session_info or {}).get("company_role") or (active_company or {}).get("role"),
                            },
                            "active_company": active_company,
                            "memberships": memberships,
                        }
                    )
                )
            else:
                response = make_response(redirect(_build_dashboard_redirect(raw_token)))

            # Set HttpOnly, SameSite=Lax cookies
            _set_auth_cookies(response, raw_token, user_id=user["id"], company_id=resolved_cid)
            return response

        return _render_auth_form(
            200,
            title="Analyst Login",
            button_text="Sign In",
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
                return _render_auth_form(
                    400,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                )

            if len(password) < 12:
                error_msg = "Password must be at least 12 characters long."
                if request.is_json:
                    return jsonify({"error": error_msg}), 400
                return _render_auth_form(
                    400,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                )

            existing = get_user_by_username(username, app.config["DB_PATH"])
            if existing:
                error_msg = f"Username '{username}' is already taken."
                if request.is_json:
                    return jsonify({"error": error_msg}), 409
                return _render_auth_form(
                    409,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                )

            pwd_hash, salt = hash_password(password)
            try:
                user_id = create_user(username, email, pwd_hash, salt, db_path=app.config["DB_PATH"])
            except Exception as e:
                error_msg, status_code = _classify_registration_error(e)
                if request.is_json:
                    return jsonify({"error": error_msg}), status_code
                return _render_auth_form(
                    status_code,
                    title="Register Analyst Account",
                    button_text="Create Account",
                    is_register=True,
                    error=error_msg,
                )

            raw_token, _ = create_session(user_id, app.config["DB_PATH"])
            session_info = validate_session(raw_token, app.config["DB_PATH"])
            default_cid = session_info.get("company_id") if session_info else None
            memberships = list_user_companies(
                user_id,
                db_path=app.config["DB_PATH"],
                active_company_id=default_cid,
            )
            active_company = memberships[0] if memberships else None
            resolved_cid = active_company["company_id"] if active_company else default_cid

            if request.is_json:
                response = make_response(
                    jsonify(
                        {
                            "status": "success",
                            "message": "Account created successfully",
                            "user": {
                                "id": user_id,
                                "username": username,
                                "email": email,
                                "company_id": resolved_cid,
                            },
                            "active_company": active_company,
                            "memberships": memberships,
                        }
                    ),
                    201,
                )
            else:
                response = make_response(redirect(_build_dashboard_redirect(raw_token)))

            _set_auth_cookies(response, raw_token, user_id=user_id, company_id=resolved_cid)
            return response

        return _render_auth_form(
            200,
            title="Register Analyst Account",
            button_text="Create Account",
            is_register=True,
        )

    @app.route("/register-company", methods=["GET", "POST"])
    def register_company_page():
        """HTML workflow allowing a new owner to register a company and sign into the dashboard."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form
            try:
                result = register_company_and_owner(
                    company_name=data.get("company_name", ""),
                    company_slug=data.get("company_slug"),
                    username=data.get("username", ""),
                    email=data.get("email", ""),
                    password=data.get("password", ""),
                    db_path=app.config["DB_PATH"],
                )
            except Exception as exc:
                if request.is_json:
                    return _tenant_error_response(exc)
                safe_err, status_code = _classify_registration_error(exc)
                return _render_auth_form(
                    status_code,
                    title="Register Company Account",
                    button_text="Create Company & Owner",
                    is_company_register=True,
                    error=safe_err,
                )

            raw_token, _ = create_session(result["user_id"], app.config["DB_PATH"])
            if request.is_json:
                resp = make_response(
                    jsonify(
                        {
                            "status": "success",
                            "user": {"id": result["user_id"], "username": result["username"], "company_id": result["company_id"]},
                            "company": {"company_id": result["company_id"], "name": result["company_name"], "slug": result["company_slug"], "role": "owner"},
                        }
                    ),
                    201,
                )
            else:
                resp = make_response(redirect(_build_dashboard_redirect(raw_token)))
            _set_auth_cookies(resp, raw_token, user_id=result["user_id"], company_id=result["company_id"])
            return resp

        return _render_auth_form(
            200,
            title="Register Company Account",
            button_text="Create Company & Owner",
            is_company_register=True,
        )

    @app.route("/logout", methods=["GET", "POST"])
    def logout():
        if request.method == "GET":
            csrf_token, new_cookie = _ensure_csrf_context()
            resp = make_response(
                render_template_string(
                    LOGOUT_HTML_TEMPLATE,
                    csrf_token=csrf_token,
                    dashboard_url=app.config["STREAMLIT_URL"],
                ),
                200,
            )
            _set_csrf_cookie(resp, new_cookie)
            resp.headers["Cache-Control"] = "no-store"
            return resp

        token = request.cookies.get("session_token")
        if token:
            revoke_session(token, app.config["DB_PATH"])

        if request.is_json:
            response = make_response(jsonify({"status": "logged_out"}))
        else:
            response = make_response(redirect("/login"))

        _clear_auth_cookies(response)
        return response

    @app.route("/api/csrf-token", methods=["GET"])
    def issue_csrf_token():
        """Issue an anti-CSRF token bound to an HttpOnly cookie for interactive browser clients."""
        csrf_token, new_cookie = _ensure_csrf_context()
        resp = make_response(jsonify({"csrf_token": csrf_token}), 200)
        _set_csrf_cookie(resp, new_cookie)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        return resp

    @app.route("/api/session", methods=["GET"])
    def session_status():
        user, memberships, active_company, _ = _resolve_authenticated_context()
        if user:
            return jsonify(
                {
                    "authenticated": True,
                    "user": user,
                    "active_company": active_company,
                    "memberships": memberships,
                }
            )
        return jsonify({"authenticated": False, "user": None, "active_company": None, "memberships": []}), 401

    # ==========================================
    # Multi-Tenant Company, Website & API Key Endpoints
    # ==========================================

    @app.route("/api/companies/register", methods=["POST"])
    def api_register_company():
        """Register a new company alongside its first owner account."""
        if not request.is_json:
            return jsonify({"error": "bad_request", "message": "Request body must be valid JSON."}), 400
        payload = request.get_json(silent=True) or {}
        try:
            result = register_company_and_owner(
                company_name=payload.get("company_name", ""),
                company_slug=payload.get("company_slug"),
                username=payload.get("username", ""),
                email=payload.get("email", ""),
                password=payload.get("password", ""),
                db_path=app.config["DB_PATH"],
            )
            raw_token, _ = create_session(result["user_id"], app.config["DB_PATH"])
            memberships = list_user_companies(
                result["user_id"],
                db_path=app.config["DB_PATH"],
                active_company_id=result["company_id"],
            )
            active_company = memberships[0] if memberships else {
                "company_id": result["company_id"],
                "name": result["company_name"],
                "slug": result["company_slug"],
                "status": "active",
                "role": "owner",
            }
            response = make_response(
                jsonify(
                    {
                        "status": "success",
                        "user": {
                            "id": result["user_id"],
                            "username": result["username"],
                            "email": result["email"],
                            "company_id": result["company_id"],
                            "company_role": "owner",
                        },
                        "company": active_company,
                        "memberships": memberships,
                    }
                ),
                201,
            )
            _set_auth_cookies(
                response,
                raw_token,
                user_id=result["user_id"],
                company_id=result["company_id"],
            )
            return response
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/companies", methods=["GET"])
    def api_list_companies():
        """List companies accessible to the currently authenticated user."""
        user, memberships, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        return jsonify({"companies": memberships, "active_company": active_company}), 200

    @app.route("/api/companies/switch", methods=["POST"])
    def api_switch_company():
        """Switch the user's server-validated active company context."""
        user, _, _, raw_token = _resolve_authenticated_context()
        if not user or not raw_token:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        if not request.is_json:
            return jsonify({"error": "bad_request", "message": "Request body must be valid JSON."}), 400
        payload = request.get_json(silent=True) or {}
        raw_cid = payload.get("company_id")
        try:
            target_cid = int(raw_cid)
        except (TypeError, ValueError):
            return jsonify({"error": "validation_error", "message": "Valid integer 'company_id' is required."}), 400

        membership = get_user_company_membership(user["id"], target_cid, db_path=app.config["DB_PATH"])
        if not membership:
            return jsonify({"error": "forbidden", "message": "Access denied: User does not belong to target company."}), 403

        active_company = {
            "company_id": membership["company_id"],
            "name": membership["company_name"],
            "slug": membership["company_slug"],
            "status": membership["company_status"],
            "role": membership["role"],
        }
        response = make_response(jsonify({"status": "switched", "active_company": active_company}), 200)
        _set_auth_cookies(response, raw_token, user_id=user["id"], company_id=target_cid)
        return response

    @app.route("/api/companies/<int:company_id>/members", methods=["GET", "POST"])
    def api_company_members(company_id: int):
        """List or add company members with strict role enforcement."""
        user, _, _, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            if request.method == "GET":
                members = list_company_members(company_id, user["id"], db_path=app.config["DB_PATH"])
                return jsonify({"company_id": company_id, "members": members}), 200

            if not request.is_json:
                return jsonify({"error": "bad_request", "message": "Request body must be valid JSON."}), 400
            payload = request.get_json(silent=True) or {}
            identifier = (payload.get("username") or payload.get("email") or payload.get("identifier") or "").strip()
            role = payload.get("role", "analyst")
            created = add_company_member(
                company_id=company_id,
                requesting_user_id=user["id"],
                target_identifier=identifier,
                role=role,
                db_path=app.config["DB_PATH"],
            )
            return jsonify({"status": "added", "member": created}), 201
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/companies/<int:company_id>/members/<int:target_user_id>", methods=["PATCH", "DELETE"])
    def api_company_member_detail(company_id: int, target_user_id: int):
        """Update role or remove a member from a company."""
        user, _, _, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            if request.method == "PATCH":
                if not request.is_json:
                    return jsonify({"error": "bad_request", "message": "Request body must be valid JSON."}), 400
                payload = request.get_json(silent=True) or {}
                updated = update_company_member_role(
                    company_id=company_id,
                    requesting_user_id=user["id"],
                    target_user_id=target_user_id,
                    new_role=payload.get("role", ""),
                    db_path=app.config["DB_PATH"],
                )
                return jsonify({"status": "updated", "member": updated}), 200

            removed = remove_company_member(
                company_id=company_id,
                requesting_user_id=user["id"],
                target_user_id=target_user_id,
                db_path=app.config["DB_PATH"],
            )
            if not removed:
                return jsonify({"error": "not_found", "message": "Target user is not a member of this company."}), 404
            return jsonify({"status": "removed", "company_id": company_id, "user_id": target_user_id}), 200
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/websites", methods=["GET", "POST"])
    def api_websites():
        """List websites for verified company context or register a new website."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            if request.method == "GET":
                cid = _resolve_target_company_id(user, active_company, request.args.get("company_id"))
                sites = list_company_websites(cid, user["id"], db_path=app.config["DB_PATH"])
                return jsonify({"company_id": cid, "websites": sites}), 200

            if not request.is_json:
                return jsonify({"error": "bad_request", "message": "Request body must be valid JSON."}), 400
            payload = request.get_json(silent=True) or {}
            cid = _resolve_target_company_id(user, active_company, payload.get("company_id"))
            website = register_website(
                company_id=cid,
                requesting_user_id=user["id"],
                name=payload.get("name", ""),
                domain=payload.get("domain", ""),
                environment=payload.get("environment", "production"),
                db_path=app.config["DB_PATH"],
            )
            return jsonify({"status": "created", "website": website}), 201
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/websites/<int:website_id>", methods=["GET", "PATCH"])
    def api_website_detail(website_id: int):
        """Get or update website details strictly within active verified company."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            cid = _resolve_target_company_id(user, active_company)
            if request.method == "GET":
                site = get_website_for_company(cid, website_id, user["id"], db_path=app.config["DB_PATH"])
                if not site:
                    return jsonify({"error": "not_found", "message": "Website not found in active company."}), 404
                return jsonify({"website": site}), 200

            if not request.is_json:
                return jsonify({"error": "bad_request", "message": "Request body must be valid JSON."}), 400
            payload = request.get_json(silent=True) or {}
            if "company_id" in payload and int(payload["company_id"]) != cid:
                return jsonify({"error": "forbidden", "message": "Website company ownership cannot be reassigned."}), 403
            updated = update_website_details(
                company_id=cid,
                website_id=website_id,
                requesting_user_id=user["id"],
                name=payload.get("name"),
                domain=payload.get("domain"),
                environment=payload.get("environment"),
                status=payload.get("status"),
                db_path=app.config["DB_PATH"],
            )
            return jsonify({"status": "updated", "website": updated}), 200
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/websites/<int:website_id>/activate", methods=["POST"])
    def api_activate_website(website_id: int):
        """Activate a website under active company."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            cid = _resolve_target_company_id(user, active_company)
            updated = set_website_status(cid, website_id, user["id"], "active", db_path=app.config["DB_PATH"])
            return jsonify({"status": "activated", "website": updated}), 200
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/websites/<int:website_id>/deactivate", methods=["POST"])
    def api_deactivate_website(website_id: int):
        """Deactivate a website under active company."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            cid = _resolve_target_company_id(user, active_company)
            updated = set_website_status(cid, website_id, user["id"], "disabled", db_path=app.config["DB_PATH"])
            return jsonify({"status": "deactivated", "website": updated}), 200
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/websites/<int:website_id>/api-keys", methods=["GET", "POST"])
    def api_website_keys(website_id: int):
        """List metadata (no hashes/secrets) or issue a new one-time API key for a website."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            cid = _resolve_target_company_id(user, active_company)
            site = get_website_for_company(cid, website_id, user["id"], db_path=app.config["DB_PATH"])
            if not site:
                return jsonify({"error": "not_found", "message": "Website not found in active company."}), 404

            if request.method == "GET":
                keys = list_website_api_keys(cid, user["id"], website_id=website_id, db_path=app.config["DB_PATH"])
                return jsonify({"company_id": cid, "website_id": website_id, "api_keys": keys}), 200

            payload = request.get_json(silent=True) or {}
            label = payload.get("label", "Default Key")
            issued = issue_website_api_key(
                company_id=cid,
                website_id=website_id,
                requesting_user_id=user["id"],
                label=label,
                db_path=app.config["DB_PATH"],
            )
            resp = make_response(jsonify({"status": "issued", "api_key_record": issued}), 201)
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Pragma"] = "no-cache"
            return resp
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/websites/<int:website_id>/api-keys/rotate", methods=["POST"])
    def api_rotate_website_key(website_id: int):
        """Revoke active keys and issue a new one-time API key for a website."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            cid = _resolve_target_company_id(user, active_company)
            payload = request.get_json(silent=True) or {}
            rotated = rotate_website_api_key(
                company_id=cid,
                website_id=website_id,
                requesting_user_id=user["id"],
                label=payload.get("label", "Rotated Key"),
                db_path=app.config["DB_PATH"],
            )
            resp = make_response(jsonify({"status": "rotated", "api_key_record": rotated}), 201)
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Pragma"] = "no-cache"
            return resp
        except Exception as e:
            return _tenant_error_response(e)

    @app.route("/api/api-keys/<int:key_id>/revoke", methods=["POST"])
    def api_revoke_key(key_id: int):
        """Revoke a specific API key belonging to active company."""
        user, _, active_company, _ = _resolve_authenticated_context()
        if not user:
            return jsonify({"error": "unauthorized", "message": "Authentication required."}), 401
        try:
            cid = _resolve_target_company_id(user, active_company)
            revoked = revoke_website_api_key(cid, key_id, user["id"], db_path=app.config["DB_PATH"])
            if not revoked:
                return jsonify({"error": "not_found", "message": "Active API key not found in active company."}), 404
            return jsonify({"status": "revoked", "key_id": key_id}), 200
        except Exception as e:
            return _tenant_error_response(e)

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
