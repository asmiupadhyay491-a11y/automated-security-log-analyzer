"""
test_auth_gateway.py - Integration tests for the Flask Auth Gateway.

Verifies:
1. Setting real HttpOnly, SameSite=Lax cookies upon login and registration.
2. Immediate cookie clearing upon logout (Max-Age=0).
3. JSON and form authentication workflows.
4. /api/session endpoint authentication states.
"""

from pathlib import Path
import pytest
from src.auth_gateway import create_auth_app
from src.database import init_database, create_user
from src.auth import hash_password


@pytest.fixture
def gateway_app(tmp_path: Path):
    """Create Flask test client wired to an isolated SQLite test database."""
    db_file = tmp_path / "gateway_test.db"
    init_database(db_file)

    # Pre-populate a test user
    pwd_hash, salt = hash_password("AnalystSecretPass123!")
    create_user("lead_analyst", "lead@soc.test", pwd_hash, salt, db_path=db_file)

    app = create_auth_app(db_path=db_file, streamlit_url="http://localhost:8501")
    app.config["TESTING"] = True
    return app


def test_gateway_login_sets_httponly_samesite_cookie(gateway_app):
    """Verify that logging in sets a real HttpOnly, SameSite=Lax cookie with 7-day TTL."""
    client = gateway_app.test_client()

    response = client.post(
        "/login",
        data={"username": "lead_analyst", "password": "AnalystSecretPass123!"},
        follow_redirects=False,
    )

    # Should redirect to Streamlit (302)
    assert response.status_code == 302
    assert response.headers["Location"] == "http://localhost:8501"

    # Inspect Set-Cookie header
    cookie_header = response.headers.get("Set-Cookie", "")
    assert "session_token=" in cookie_header
    assert "HttpOnly" in cookie_header
    assert "SameSite=Lax" in cookie_header
    assert "Path=/" in cookie_header
    # 7 days = 604800 seconds
    assert "Max-Age=604800" in cookie_header


def test_gateway_invalid_credentials_rejected(gateway_app):
    """Verify that bad credentials return 401 and do NOT set a session cookie."""
    client = gateway_app.test_client()

    response = client.post(
        "/login",
        data={"username": "lead_analyst", "password": "WrongPassword!"},
    )

    assert response.status_code == 401
    assert "session_token" not in response.headers.get("Set-Cookie", "")


def test_gateway_logout_clears_cookie(gateway_app):
    """Verify that logging out revokes session and expires the cookie immediately."""
    client = gateway_app.test_client()

    # First log in
    client.post(
        "/login",
        data={"username": "lead_analyst", "password": "AnalystSecretPass123!"},
    )

    # Now log out
    logout_resp = client.post("/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    assert logout_resp.headers["Location"] == "/login"

    # Set-Cookie must instruct browser to expire the cookie immediately
    cookie_header = logout_resp.headers.get("Set-Cookie", "")
    assert "session_token=" in cookie_header
    assert "Max-Age=0" in cookie_header or "expires=Thu, 01 Jan 1970" in cookie_header


def test_gateway_registration_flow(gateway_app):
    """Verify registration sets HttpOnly cookie and creates user in database."""
    client = gateway_app.test_client()

    reg_resp = client.post(
        "/register",
        data={
            "username": "new_recruit",
            "email": "recruit@soc.test",
            "password": "RecruitPassword123!",
        },
        follow_redirects=False,
    )

    assert reg_resp.status_code == 302
    assert reg_resp.headers["Location"] == "http://localhost:8501"

    cookie_header = reg_resp.headers.get("Set-Cookie", "")
    assert "session_token=" in cookie_header
    assert "HttpOnly" in cookie_header
    assert "SameSite=Lax" in cookie_header


def test_gateway_api_session_check(gateway_app):
    """Verify /api/session endpoint reports authentication status accurately."""
    client = gateway_app.test_client()

    # Unauthenticated
    unauth_resp = client.get("/api/session")
    assert unauth_resp.status_code == 401
    assert unauth_resp.get_json()["authenticated"] is False

    # Authenticate
    client.post(
        "/login",
        json={"username": "lead_analyst", "password": "AnalystSecretPass123!"},
    )

    # Check session
    auth_resp = client.get("/api/session")
    assert auth_resp.status_code == 200
    json_data = auth_resp.get_json()
    assert json_data["authenticated"] is True
    assert json_data["user"]["username"] == "lead_analyst"


def test_gateway_login_rate_limiting_blocks_after_threshold(tmp_path: Path):
    """Verify that exceeding max failed attempts triggers HTTP 429 Too Many Requests."""
    db_file = tmp_path / "rate_limit_test.db"
    init_database(db_file)
    pwd_hash, salt = hash_password("ValidPass123!")
    create_user("target_analyst", "analyst@soc.test", pwd_hash, salt, db_path=db_file)

    # Configure gateway with max 3 attempts
    app = create_auth_app(db_path=db_file, max_login_attempts=3, rate_limit_window_seconds=60)
    app.config["TESTING"] = True
    client = app.test_client()

    # Attempts 1, 2, 3: fail with 401
    for _ in range(3):
        resp = client.post(
            "/login",
            json={"username": "target_analyst", "password": "WrongPassword!"},
        )
        assert resp.status_code == 401

    # Attempt 4: blocked by rate limiter with 429
    blocked_resp = client.post(
        "/login",
        json={"username": "target_analyst", "password": "WrongPassword!"},
    )
    assert blocked_resp.status_code == 429
    assert blocked_resp.get_json()["error"] == "rate_limited"
    assert "Retry-After" in blocked_resp.headers


def test_gateway_login_rate_limiting_clears_on_successful_auth(tmp_path: Path):
    """Verify that a successful login clears previous failure counts."""
    db_file = tmp_path / "rate_limit_reset.db"
    init_database(db_file)
    pwd_hash, salt = hash_password("ValidPass123!")
    create_user("target_analyst", "analyst@soc.test", pwd_hash, salt, db_path=db_file)

    app = create_auth_app(db_path=db_file, max_login_attempts=3, rate_limit_window_seconds=60)
    app.config["TESTING"] = True
    client = app.test_client()

    # 2 failed attempts
    client.post("/login", json={"username": "target_analyst", "password": "WrongPassword!"})
    client.post("/login", json={"username": "target_analyst", "password": "WrongPassword!"})

    # Successful login resets the counter
    success_resp = client.post(
        "/login",
        json={"username": "target_analyst", "password": "ValidPass123!"},
    )
    assert success_resp.status_code == 200

    # Rate limiter for this client IP is now empty
    client_ip = "127.0.0.1"
    assert len(app.rate_limiter.attempts[client_ip]) == 0


def test_gateway_registration_password_length_enforcement(gateway_app):
    """Verify that analyst registration enforces the new 12-character minimum password policy."""
    client = gateway_app.test_client()

    # Below 12 characters (11 chars) must be rejected with 400
    short_resp = client.post(
        "/register",
        json={
            "username": "short_pw_analyst",
            "email": "short@soc.test",
            "password": "ShortPass1!",  # 11 chars
        },
    )
    assert short_resp.status_code == 400
    assert "Password must be at least 12 characters long." in short_resp.json["error"]

    # Exactly 12 characters must be accepted
    exact_resp = client.post(
        "/register",
        json={
            "username": "exact_pw_analyst",
            "email": "exact@soc.test",
            "password": "ExactPass12!",  # 12 chars
        },
    )
    assert exact_resp.status_code == 201
    assert exact_resp.json["status"] == "success"


def test_gateway_secret_key_configuration(tmp_path: Path, monkeypatch):
    """Verify Flask SECRET_KEY is dynamically loaded from environment or securely generated."""
    db_file = tmp_path / "secret_key_test.db"

    # 1. Custom SECRET_KEY from environment
    monkeypatch.setenv("SECRET_KEY", "custom-super-secure-production-secret-key")
    app1 = create_auth_app(db_path=db_file)
    assert app1.config["SECRET_KEY"] == "custom-super-secure-production-secret-key"

    # 2. Random fallback when SECRET_KEY is unset
    monkeypatch.delenv("SECRET_KEY", raising=False)
    app2 = create_auth_app(db_path=db_file)
    assert app2.config["SECRET_KEY"] != "sec-analyzer-gateway-secret-key-change-in-prod"
    assert len(app2.config["SECRET_KEY"]) >= 32


def test_gateway_logout_cookie_security_attributes(gateway_app):
    """Verify logout cookie-clearing attributes match secure standards."""
    client = gateway_app.test_client()

    logout_resp = client.get("/logout")
    cookie_header = logout_resp.headers.get("Set-Cookie", "")
    assert "session_token=" in cookie_header
    assert "Max-Age=0" in cookie_header or "expires=Thu, 01 Jan 1970" in cookie_header
    assert "HttpOnly" in cookie_header
    assert "SameSite=Lax" in cookie_header

    # Test under HTTPS context
    https_resp = client.get("/logout", base_url="https://localhost:5000")
    https_cookie = https_resp.headers.get("Set-Cookie", "")
    assert "Secure" in https_cookie


def test_gateway_cross_domain_login_issues_single_use_auth_code(tmp_path: Path):
    """Verify cross-domain login redirects with short-lived single-use auth_code (never session_token)."""
    from urllib.parse import parse_qs, urlparse
    from src.auth import validate_session

    db_file = tmp_path / "handoff_test.db"
    init_database(db_file)
    pwd_hash, salt = hash_password("AnalystSecretPass123!")
    create_user("cloud_analyst", "cloud@soc.test", pwd_hash, salt, db_path=db_file)

    app = create_auth_app(
        db_path=db_file,
        streamlit_url="https://analyzer-dashboard.streamlit.app",
        handoff_secret="handoff-backchannel-secret-2026",
    )
    app.config["TESTING"] = True
    client = app.test_client()

    # Authenticate through simulated Render HTTPS edge proxy
    proxy_headers = {
        "X-Forwarded-For": "203.0.113.10",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "analyzer-gateway.onrender.com",
    }
    login_resp = client.post(
        "/login",
        data={"username": "cloud_analyst", "password": "AnalystSecretPass123!"},
        headers=proxy_headers,
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    location = login_resp.headers["Location"]
    assert location.startswith("https://analyzer-dashboard.streamlit.app")
    assert "auth_code=" in location
    assert "session_token=" not in location

    auth_code = parse_qs(urlparse(location).query)["auth_code"][0]
    assert len(auth_code) >= 32

    # 1. Exchange fails without valid AUTH_HANDOFF_SECRET
    unauth_ex = client.post("/api/auth/exchange", json={"code": auth_code})
    assert unauth_ex.status_code == 401
    wrong_ex = client.post(
        "/api/auth/exchange",
        json={"code": auth_code},
        headers={"X-API-Key": "wrong-secret"},
    )
    assert wrong_ex.status_code == 401

    # 2. First exchange with valid secret returns real session_token
    ok_ex = client.post(
        "/api/auth/exchange",
        json={"code": auth_code},
        headers={"X-API-Key": "handoff-backchannel-secret-2026"},
    )
    assert ok_ex.status_code == 200
    assert "no-store" in ok_ex.headers.get("Cache-Control", "")
    session_token = ok_ex.get_json()["session_token"]
    assert session_token not in location

    # Returned session_token is valid for cloud_analyst
    validated = validate_session(session_token, db_path=db_file)
    assert validated is not None
    assert validated["username"] == "cloud_analyst"

    # 3. Replay attempt with the same auth_code must be rejected with 401
    replay_ex = client.post(
        "/api/auth/exchange",
        json={"code": auth_code},
        headers={"X-API-Key": "handoff-backchannel-secret-2026"},
    )
    assert replay_ex.status_code == 401
    assert replay_ex.get_json()["error"] == "invalid_or_expired_code"


def test_gateway_expired_auth_code_and_revoked_session_rejected(tmp_path: Path, monkeypatch):
    """Verify expired auth_codes, revoked sessions, and unconfigured handoff secrets fail closed."""
    from urllib.parse import parse_qs, urlparse
    from src.auth import revoke_session

    db_file = tmp_path / "handoff_expiry.db"
    init_database(db_file)
    pwd_hash, salt = hash_password("AnalystSecretPass123!")
    create_user("expiry_analyst", "exp@soc.test", pwd_hash, salt, db_path=db_file)

    # 1. Expired code test using monotonic time advance
    monkeypatch.delenv("AUTH_HANDOFF_SECRET", raising=False)
    app = create_auth_app(
        db_path=db_file,
        streamlit_url="https://dashboard.streamlit.app",
        handoff_secret="secret-ttl-test",
        auth_code_ttl_seconds=30,
    )
    client = app.test_client()

    current_time = [1000.0]
    monkeypatch.setattr("src.auth_gateway.time.monotonic", lambda: current_time[0])

    resp = client.post(
        "/login",
        data={"username": "expiry_analyst", "password": "AnalystSecretPass123!"},
        headers={"X-Forwarded-Host": "gw.onrender.com", "X-Forwarded-Proto": "https"},
        follow_redirects=False,
    )
    code1 = parse_qs(urlparse(resp.headers["Location"]).query)["auth_code"][0]

    # Advance past 30s TTL
    current_time[0] += 45.0
    expired_ex = client.post(
        "/api/auth/exchange",
        json={"code": code1},
        headers={"X-API-Key": "secret-ttl-test"},
    )
    assert expired_ex.status_code == 401

    # 2. Session revoked before code exchange must fail exchange
    resp2 = client.post(
        "/login",
        data={"username": "expiry_analyst", "password": "AnalystSecretPass123!"},
        headers={"X-Forwarded-Host": "gw.onrender.com", "X-Forwarded-Proto": "https"},
        follow_redirects=False,
    )
    code2 = parse_qs(urlparse(resp2.headers["Location"]).query)["auth_code"][0]
    raw_token = app.auth_code_store._codes[code2][0]
    revoke_session(raw_token, db_path=db_file)

    revoked_ex = client.post(
        "/api/auth/exchange",
        json={"code": code2},
        headers={"X-API-Key": "secret-ttl-test"},
    )
    assert revoked_ex.status_code == 401
    assert revoked_ex.get_json()["error"] == "session_invalid"

    # 3. Unconfigured handoff secret returns 503 fail-closed
    app_no_secret = create_auth_app(db_path=db_file)
    no_secret_resp = app_no_secret.test_client().post("/api/auth/exchange", json={"code": "anything"})
    assert no_secret_resp.status_code == 503


def test_gateway_proxyfix_client_ip_and_https_secure_cookie(tmp_path: Path):
    """Verify ProxyFix trusts strictly 1 proxy hop and propagates X-Forwarded-Proto for Secure cookies."""
    db_file = tmp_path / "proxyfix_gw.db"
    init_database(db_file)
    pwd_hash, salt = hash_password("AnalystSecretPass123!")
    create_user("proxy_analyst", "proxy@soc.test", pwd_hash, salt, db_path=db_file)

    app = create_auth_app(db_path=db_file, max_login_attempts=2, rate_limit_window_seconds=60)
    client = app.test_client()

    # Spoofing leftmost X-Forwarded-For must NOT bypass rate limiter for rightmost proxy IP 203.0.113.77
    client.post(
        "/login",
        json={"username": "proxy_analyst", "password": "WrongPassword!"},
        headers={"X-Forwarded-For": "10.0.0.1, 203.0.113.77", "X-Forwarded-Proto": "https"},
    )
    client.post(
        "/login",
        json={"username": "proxy_analyst", "password": "WrongPassword!"},
        headers={"X-Forwarded-For": "192.0.2.55, 203.0.113.77", "X-Forwarded-Proto": "https"},
    )
    limited_resp = client.post(
        "/login",
        json={"username": "proxy_analyst", "password": "WrongPassword!"},
        headers={"X-Forwarded-For": "198.51.100.9, 203.0.113.77", "X-Forwarded-Proto": "https"},
    )
    assert limited_resp.status_code == 429

    # Different real client IP succeeds and receives Secure cookie due to X-Forwarded-Proto: https
    ok_resp = client.post(
        "/login",
        json={"username": "proxy_analyst", "password": "AnalystSecretPass123!"},
        headers={"X-Forwarded-For": "203.0.113.88", "X-Forwarded-Proto": "https"},
    )
    assert ok_resp.status_code == 200
    assert "Secure" in ok_resp.headers.get("Set-Cookie", "")


def test_gateway_health_endpoint(gateway_app):
    """Verify Render /health endpoint responds with HTTP 200 OK."""
    resp = gateway_app.test_client().get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}
