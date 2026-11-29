"""
test_demo_and_ingestion.py - Integration & Unit Tests for Phase 4:
Live Authentication Event Ingestion, Demo Website, and Application Blacklist.

Runs completely offline without requiring live Supabase credentials.
Verifies:
1. Ingestion API authentication (X-API-Key, Bearer token, timing-safe checks).
2. Event payload validation (IPv4/IPv6, status enums, username sanitization, JSON structure).
3. Event persistence in database (SQLite and mocked Supabase connection).
4. Application-level IP blacklist check endpoint.
5. Demo Login Website registration, success/failure event generation, and 403 blocking on blacklisted IPs.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from src.auth_gateway import create_auth_app
from src.database import (
    init_database,
    record_auth_event,
    is_ip_blacklisted,
    add_blocked_ip,
    get_user_reports,
    get_report_details,
)
from src.demo_website import (
    create_demo_app,
    init_demo_database,
    get_demo_user,
    create_demo_user,
)
from src.ingestion_api import DEFAULT_INGESTION_KEY


# ==========================================
# Fixtures
# ==========================================

@pytest.fixture
def analyzer_client(tmp_path: Path):
    """Flask test client for Analyzer Gateway & Ingestion API using isolated SQLite test database."""
    test_db = tmp_path / "analyzer_test.db"
    init_database(test_db)
    app = create_auth_app(db_path=test_db, streamlit_url="http://localhost:8501")
    app.config["TESTING"] = True
    app.config["DB_PATH"] = test_db
    with app.test_client() as client:
        yield client, test_db


@pytest.fixture
def demo_client(tmp_path: Path):
    """Flask test client for Demo Login Website using isolated SQLite demo database."""
    demo_db = tmp_path / "demo_portal_test.db"
    init_demo_database(demo_db)
    app = create_demo_app(
        db_path=demo_db,
        api_url="http://localhost:5000",
        api_key=DEFAULT_INGESTION_KEY,
    )
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client, demo_db


# ==========================================
# 1. Ingestion API Authentication Tests
# ==========================================

def test_ingest_event_unauthorized_without_key(analyzer_client):
    """Verify that posting to /api/events/ingest without an API key is rejected with 401."""
    client, _ = analyzer_client
    payload = {
        "source_ip": "198.51.100.45",
        "username": "alex.turner",
        "event_type": "LOGIN",
        "status": "FAILURE",
    }
    resp = client.post("/api/events/ingest", json=payload)
    assert resp.status_code == 401
    assert "Invalid or missing X-API-Key" in resp.json["message"]


def test_ingest_event_unauthorized_with_wrong_key(analyzer_client):
    """Verify that posting with an incorrect API key is rejected with 401."""
    client, _ = analyzer_client
    payload = {
        "source_ip": "198.51.100.45",
        "username": "alex.turner",
        "event_type": "LOGIN",
        "status": "FAILURE",
    }
    resp = client.post(
        "/api/events/ingest",
        json=payload,
        headers={"X-API-Key": "wrong-secret-token"},
    )
    assert resp.status_code == 401
    assert "Invalid or missing X-API-Key" in resp.json["message"]


def test_ingest_event_accepts_valid_api_key_header_and_bearer(analyzer_client):
    """Verify that valid X-API-Key and Bearer Authorization headers are accepted."""
    client, _ = analyzer_client
    payload = {
        "source_ip": "172.16.5.12",
        "username": "lead_analyst",
        "event_type": "LOGIN",
        "status": "SUCCESS",
    }
    # Test 1: X-API-Key header
    resp1 = client.post(
        "/api/events/ingest",
        json=payload,
        headers={"X-API-Key": DEFAULT_INGESTION_KEY},
    )
    assert resp1.status_code == 201
    assert resp1.json["status"] == "accepted"
    assert resp1.json["event_status"] == "SUCCESS"

    # Test 2: Authorization: Bearer <key> header
    resp2 = client.post(
        "/api/events/ingest",
        json=payload,
        headers={"Authorization": f"Bearer {DEFAULT_INGESTION_KEY}"},
    )
    assert resp2.status_code == 201
    assert resp2.json["status"] == "accepted"


# ==========================================
# 2. Event Payload Validation Tests
# ==========================================

def test_ingest_event_rejects_non_json_payload(analyzer_client):
    """Verify that non-JSON request body returns 400 Bad Request."""
    client, _ = analyzer_client
    resp = client.post(
        "/api/events/ingest",
        data="raw string not json",
        headers={"X-API-Key": DEFAULT_INGESTION_KEY, "Content-Type": "text/plain"},
    )
    assert resp.status_code == 400
    assert "must be valid JSON" in resp.json["message"]


def test_ingest_event_rejects_invalid_ip_format(analyzer_client):
    """Verify that malformed or non-IP strings are rejected with 400."""
    client, _ = analyzer_client
    payload = {
        "source_ip": "not-an-ip-address; DROP TABLE users;",
        "username": "attacker",
        "event_type": "LOGIN",
        "status": "FAILURE",
    }
    resp = client.post(
        "/api/events/ingest",
        json=payload,
        headers={"X-API-Key": DEFAULT_INGESTION_KEY},
    )
    assert resp.status_code == 400
    assert "Invalid IP address format" in resp.json["message"]


def test_ingest_event_rejects_missing_username(analyzer_client):
    """Verify that empty or missing username returns 400."""
    client, _ = analyzer_client
    payload = {
        "source_ip": "198.51.100.45",
        "username": "   ",
        "event_type": "LOGIN",
        "status": "FAILURE",
    }
    resp = client.post(
        "/api/events/ingest",
        json=payload,
        headers={"X-API-Key": DEFAULT_INGESTION_KEY},
    )
    assert resp.status_code == 400
    assert "username" in resp.json["message"]


def test_ingest_event_rejects_invalid_status_enum(analyzer_client):
    """Verify that status values other than SUCCESS or FAILURE are rejected with 400."""
    client, _ = analyzer_client
    payload = {
        "source_ip": "198.51.100.45",
        "username": "valid_user",
        "event_type": "LOGIN",
        "status": "PENDING",  # Invalid enum
    }
    resp = client.post(
        "/api/events/ingest",
        json=payload,
        headers={"X-API-Key": DEFAULT_INGESTION_KEY},
    )
    assert resp.status_code == 400
    assert "must be 'SUCCESS' or 'FAILURE'" in resp.json["message"]


# ==========================================
# 3. Database Persistence Tests (SQLite & Supabase Mock)
# ==========================================

def test_record_auth_event_persists_in_sqlite(tmp_path: Path):
    """Verify that record_auth_event creates the live stream report and persists logs in SQLite."""
    test_db = tmp_path / "record_test.db"
    init_database(test_db)

    # Ingest 3 events (2 failures, 1 success)
    e1 = record_auth_event("2026-11-20 14:00:01", "198.51.100.45", "alex", "LOGIN", "FAILURE", db_path=test_db)
    e2 = record_auth_event("2026-11-20 14:00:02", "198.51.100.45", "alex", "LOGIN", "FAILURE", db_path=test_db)
    e3 = record_auth_event("2026-11-20 14:00:03", "198.51.100.45", "alex", "LOGIN", "SUCCESS", db_path=test_db)

    assert e1 > 0
    assert e2 > e1
    assert e3 > e2

    # Check report was created and counters updated
    reports = get_user_reports(user_id=1, db_path=test_db)
    assert len(reports) == 1
    assert reports[0]["report_title"] == "Live Demo Authentication Stream"
    assert reports[0]["total_events"] == 3
    assert reports[0]["failed_events"] == 2

    # Check report details retrieve raw logs
    details = get_report_details(reports[0]["id"], requesting_user_id=1, db_path=test_db)
    assert details["logs_count"] == 3


def test_record_auth_event_supabase_mock(monkeypatch):
    """Verify that record_auth_event executes appropriate RLS-scoped SQL in Supabase mode."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    # 1. find report -> None
    # 2. insert report -> id=7
    # 3. insert raw_log -> id=101
    # 4. update counters
    mock_cursor.fetchone.side_effect = [
        None,             # No existing report
        {"id": 7},        # New report ID
        {"id": 101},      # New raw_log ID
    ]
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        log_id = record_auth_event(
            timestamp="2026-11-20 14:05:00",
            source_ip="203.0.113.10",
            username="target_user",
            event_type="LOGIN",
            status="FAILURE",
            user_id=1,
            connection_url=test_url,
        )

        assert log_id == 101
        # Check set_config called with user_id=1
        first_call = mock_cursor.execute.call_args_list[0]
        assert "set_config('app.current_user_id'" in first_call[0][0]
        assert first_call[0][1] == ("1",)


# ==========================================
# 4. Application Blacklist Tests
# ==========================================

def test_blacklist_check_endpoint_clean_ip(analyzer_client):
    """Verify that a clean IP returns blocked=False."""
    client, _ = analyzer_client
    resp = client.get(
        "/api/blacklist/check?ip=127.0.0.1",
        headers={"X-API-Key": DEFAULT_INGESTION_KEY},
    )
    assert resp.status_code == 200
    assert resp.json["ip"] == "127.0.0.1"
    assert resp.json["blocked"] is False


def test_blacklist_check_endpoint_blocked_ip(analyzer_client):
    """Verify that an actively blacklisted IP returns blocked=True with details."""
    client, test_db = analyzer_client
    # Add a blocked IP
    add_blocked_ip(
        ip_address="198.51.100.45",
        reason="Repeated brute-force attacks",
        duration_minutes=60,
        db_path=test_db,
    )

    resp = client.get(
        "/api/blacklist/check?ip=198.51.100.45",
        headers={"X-API-Key": DEFAULT_INGESTION_KEY},
    )
    assert resp.status_code == 200
    assert resp.json["ip"] == "198.51.100.45"
    assert resp.json["blocked"] is True
    assert "Repeated brute-force" in resp.json["details"]["reason"]


def test_blacklist_check_endpoint_requires_api_key(analyzer_client):
    """Verify that /api/blacklist/check requires X-API-Key."""
    client, _ = analyzer_client
    resp = client.get("/api/blacklist/check?ip=198.51.100.45")
    assert resp.status_code == 401


# ==========================================
# 5. Demo Website Registration & Login Tests
# ==========================================

def test_demo_website_registration_and_login_success(demo_client):
    """Verify full user registration redirect and successful login flow on the demo website."""
    client, demo_db = demo_client

    # 1. Register user 'carol' without following redirect
    reg_resp = client.post(
        "/register",
        data={"username": "carol", "password": "CarolPassword123!", "simulated_ip": "127.0.0.1"},
        follow_redirects=False,
    )
    # Verify 302 Redirect to /login?registered=true
    assert reg_resp.status_code == 302
    assert reg_resp.headers["Location"] == "/login?registered=true"

    # Follow redirect and verify login page displays success banner and form action is /login
    follow_resp = client.get(reg_resp.headers["Location"])
    assert follow_resp.status_code == 200
    assert "Account created successfully" in follow_resp.text
    assert 'action="/login"' in follow_resp.text

    # Verify user saved in demo database with PBKDF2 hash
    u = get_demo_user("carol", db_path=demo_db)
    assert u is not None
    assert u["username"] == "carol"
    assert "CarolPassword123!" not in u["password_hash"]

    # 2. Login with correct password
    login_resp = client.post(
        "/login",
        data={"username": "carol", "password": "CarolPassword123!", "simulated_ip": "127.0.0.1"},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert login_resp.headers["Location"] == "/portal"
    assert "demo_user=carol" in login_resp.headers.get("Set-Cookie", "")


def test_demo_website_successful_login_dispatches_event(demo_client):
    """Verify that a successful login dispatches a SUCCESS LOGIN event to Analyzer API."""
    client, demo_db = demo_client

    # Create user
    from src.auth import hash_password
    h, s = hash_password("ValidPassword123!")
    create_demo_user("eve", h, s, db_path=demo_db)

    with patch("src.demo_website.dispatch_auth_event") as mock_dispatch:
        mock_dispatch.return_value = True
        resp = client.post(
            "/login",
            data={"username": "eve", "password": "ValidPassword123!", "simulated_ip": "198.51.100.77"},
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert mock_dispatch.called
        call_kwargs = mock_dispatch.call_args.kwargs
        assert call_kwargs["source_ip"] == "198.51.100.77"
        assert call_kwargs["username"] == "eve"
        assert call_kwargs["status"] == "SUCCESS"
        assert call_kwargs["event_type"] == "LOGIN"


def test_demo_website_duplicate_registration_rejected(demo_client):
    """Verify that attempting to register an existing username returns 409 Conflict."""
    client, _ = demo_client

    # First registration succeeds
    reg1 = client.post(
        "/register",
        data={"username": "frank", "password": "FirstPassword123!"},
        follow_redirects=False,
    )
    assert reg1.status_code == 302

    # Second registration with same username fails with 409
    reg2 = client.post(
        "/register",
        data={"username": "frank", "password": "SecondPassword123!"},
        follow_redirects=False,
    )
    assert reg2.status_code == 409
    assert "already registered" in reg2.text


def test_demo_website_login_failure_with_wrong_password(demo_client):
    """Verify that incorrect password returns 401 and invalid credentials message."""
    client, demo_db = demo_client

    # Create user
    from src.auth import hash_password
    h, s = hash_password("CorrectPass123!")
    create_demo_user("dave", h, s, db_path=demo_db)

    # Login with wrong password
    resp = client.post(
        "/login",
        data={"username": "dave", "password": "WrongPassword!", "simulated_ip": "127.0.0.1"},
        follow_redirects=False,
    )
    assert resp.status_code == 401
    assert "Invalid username or password" in resp.text


def test_demo_website_blocked_ip_receives_403(demo_client):
    """Verify that a client whose IP is blacklisted receives 403 Forbidden."""
    client, _ = demo_client

    # Mock check_ip_blacklisted to simulate a blocked IP
    with patch("src.demo_website.check_ip_blacklisted", return_value=(True, "Suspicious activity detected")):
        resp = client.post(
            "/login",
            data={"username": "anyone", "password": "anypassword", "simulated_ip": "198.51.100.45"},
            follow_redirects=False,
        )
        assert resp.status_code == 403
        assert "Access Denied" in resp.text
        assert "Application Blacklist" in resp.text


def test_demo_website_logout_clears_cookie(demo_client):
    """Verify that /logout clears the demo_user session cookie."""
    client, _ = demo_client
    resp = client.get("/logout", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/login"
    cookie_header = resp.headers.get("Set-Cookie", "")
    assert "demo_user=;" in cookie_header or "Max-Age=0" in cookie_header


# ==========================================
# 6. Hardening Tests for Ingestion Sanitization, Registration Blacklist, and Cookie Integrity
# ==========================================

def test_ingest_event_storage_error_sanitization(analyzer_client):
    """Verify that Ingestion API returns a generic error and never leaks database credentials on failure."""
    client, _ = analyzer_client
    payload = {
        "timestamp": "2026-11-20 12:00:00",
        "source_ip": "198.51.100.99",
        "username": "testuser",
        "event_type": "LOGIN",
        "status": "FAILURE",
    }

    with patch("src.ingestion_api.record_auth_event", side_effect=RuntimeError("connection error at postgresql://sec_app_user:SecretPassword123!@aws-0.supabase.com:6543/postgres")):
        resp = client.post(
            "/api/events/ingest",
            json=payload,
            headers={"X-API-Key": DEFAULT_INGESTION_KEY},
        )
        assert resp.status_code == 500
        data = resp.get_json()
        assert data["error"] == "storage_error"
        assert data["message"] == "Failed to persist authentication event."
        # Ensure sensitive database URI and passwords are not disclosed in response
        assert "SecretPassword123!" not in resp.text
        assert "postgresql://" not in resp.text


def test_demo_website_blocked_ip_cannot_register(demo_client):
    """Verify that a blacklisted IP address receives HTTP 403 on the registration route."""
    client, _ = demo_client
    blocked_ip = "198.51.100.45"

    with patch("src.demo_website.check_ip_blacklisted", return_value=(True, "Automated block: 5 failed attempts")):
        # GET request to /register with blocked IP
        get_resp = client.get(f"/register?simulated_ip={blocked_ip}")
        assert get_resp.status_code == 403
        assert "Access Denied" in get_resp.text
        assert "Application Blacklist" in get_resp.text
        assert "Automated block" in get_resp.text

        # POST attempt to create account from blocked IP
        post_resp = client.post(
            "/register",
            data={
                "username": "hacker_account",
                "password": "Password123!",
                "simulated_ip": blocked_ip,
            },
        )
        assert post_resp.status_code == 403
        assert "Access Denied" in post_resp.text


def test_demo_website_tampered_cookie_cannot_impersonate_user(demo_client):
    """Verify that forged or unsigned demo_user cookies are rejected and cannot access /portal."""
    client, demo_db = demo_client

    # 1. Plaintext unsigned cookie should not authenticate
    client.set_cookie("demo_user", "victim_analyst")
    portal_resp1 = client.get("/portal", follow_redirects=False)
    assert portal_resp1.status_code == 302
    assert portal_resp1.headers["Location"] == "/login"

    # 2. Tampered cookie with invalid signature should not authenticate
    client.set_cookie("demo_user", "victim_analyst.fake_signature_hash")
    portal_resp2 = client.get("/portal", follow_redirects=False)
    assert portal_resp2.status_code == 302
    assert portal_resp2.headers["Location"] == "/login"


# ==========================================
# 7. Deployment Hardening: Key Separation, ProxyFix, Cold Starts & Handoff Client
# ==========================================

def test_demo_secret_key_strictly_separate_from_analyst_secret_key(tmp_path: Path, monkeypatch):
    """Verify DEMO_SECRET_KEY never falls back to the analyst gateway SECRET_KEY."""
    demo_db = tmp_path / "key_sep.db"
    monkeypatch.setenv("SECRET_KEY", "analyst-gateway-secret-only")
    monkeypatch.delenv("DEMO_SECRET_KEY", raising=False)

    demo_app = create_demo_app(db_path=demo_db)
    assert demo_app.config["SECRET_KEY"] != "analyst-gateway-secret-only"
    assert len(demo_app.config["SECRET_KEY"]) >= 32

    monkeypatch.setenv("DEMO_SECRET_KEY", "demo-portal-dedicated-secret")
    demo_app2 = create_demo_app(db_path=demo_db)
    assert demo_app2.config["SECRET_KEY"] == "demo-portal-dedicated-secret"


def test_demo_website_proxyfix_client_ip_and_secure_cookie(demo_client):
    """Verify Demo Website resolves real IP via ProxyFix and sets Secure cookie over HTTPS."""
    client, demo_db = demo_client
    from src.auth import hash_password

    h, s = hash_password("ProxyDemoPass123!")
    create_demo_user("proxy_user", h, s, db_path=demo_db)

    # Verify /health endpoint responds cleanly
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.get_json() == {"status": "ok"}

    with patch("src.demo_website.check_ip_blacklisted", return_value=(False, "")) as mock_chk, \
         patch("src.demo_website.dispatch_auth_event", return_value=True) as mock_disp:
        resp = client.post(
            "/login",
            data={"username": "proxy_user", "password": "ProxyDemoPass123!"},
            headers={
                "X-Forwarded-For": "198.51.100.1, 203.0.113.42",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "demo-portal.onrender.com",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 302
        assert "Secure" in resp.headers.get("Set-Cookie", "")
        # Rightmost X-Forwarded-For IP (proxy-added) must be resolved when simulated_ip is omitted
        assert mock_chk.call_args.args[0] == "203.0.113.42"
        assert mock_disp.call_args.kwargs["source_ip"] == "203.0.113.42"


def test_demo_cold_start_retry_and_graceful_fallback(monkeypatch):
    """Verify Demo API client retries once on Render 503 wakeups and degrades gracefully on timeout."""
    import requests as req_lib
    from src.demo_website import check_ip_blacklisted, dispatch_auth_event

    monkeypatch.setattr("src.demo_website.time.sleep", lambda _: None)

    # 1. check_ip_blacklisted retries once on HTTP 503 and reads blocked response
    resp_503 = MagicMock(status_code=503)
    resp_200 = MagicMock(status_code=200)
    resp_200.json.return_value = {"blocked": True, "details": {"reason": "Brute-force block"}}

    with patch("src.demo_website.requests.get", side_effect=[resp_503, resp_200]) as mock_get:
        blocked, reason = check_ip_blacklisted("203.0.113.10", api_url="https://gw.onrender.com", api_key="k")
        assert mock_get.call_count == 2
        assert blocked is True
        assert reason == "Brute-force block"

    # 2. check_ip_blacklisted falls back gracefully on ReadTimeout
    with patch("src.demo_website.requests.get", side_effect=req_lib.exceptions.ReadTimeout("sleeping")):
        blocked, reason = check_ip_blacklisted("203.0.113.10", api_url="https://gw.onrender.com", api_key="k")
        assert blocked is False
        assert reason == ""

    # 3. dispatch_auth_event retries once on HTTP 502 and succeeds on 201
    resp_502 = MagicMock(status_code=502)
    resp_201 = MagicMock(status_code=201)
    with patch("src.demo_website.requests.post", side_effect=[resp_502, resp_201]) as mock_post:
        ok = dispatch_auth_event(
            source_ip="203.0.113.10",
            username="alice",
            status="FAILURE",
            api_url="https://gw.onrender.com",
            api_key="k",
        )
        assert mock_post.call_count == 2
        assert ok is True


def test_exchange_authorization_code_client_helper(monkeypatch):
    """Verify server-to-server authorization code exchange handles success, 503 retry, and errors."""
    import requests as req_lib
    from src.auth import exchange_authorization_code

    monkeypatch.setattr("src.auth.time.sleep", lambda _: None)

    # 1. Missing inputs / secret fail safely without network calls
    tok, err = exchange_authorization_code("", "https://gw.onrender.com", "secret")
    assert tok is None and "Missing" in err
    tok, err = exchange_authorization_code("code123", "https://gw.onrender.com", "")
    assert tok is None and "not configured" in err

    # 2. Successful exchange after transient 503 cold start
    resp_503 = MagicMock(status_code=503)
    resp_200 = MagicMock(status_code=200)
    resp_200.json.return_value = {"session_token": "real_raw_session_token_abc"}
    with patch("src.auth.requests.post", side_effect=[resp_503, resp_200]) as mock_post:
        tok, err = exchange_authorization_code("code123", "https://gw.onrender.com", "handoff-sec")
        assert mock_post.call_count == 2
        assert tok == "real_raw_session_token_abc"
        assert err is None
        assert mock_post.call_args.kwargs["headers"]["X-API-Key"] == "handoff-sec"

    # 3. Rejected code (401) does not leak secret
    resp_401 = MagicMock(status_code=401)
    with patch("src.auth.requests.post", return_value=resp_401):
        tok, err = exchange_authorization_code("replayed", "https://gw.onrender.com", "handoff-sec")
        assert tok is None
        assert "failed or expired" in err
        assert "handoff-sec" not in err

    # 4. Timeout yields friendly cold-start guidance
    with patch("src.auth.requests.post", side_effect=req_lib.exceptions.ReadTimeout("timeout")):
        tok, err = exchange_authorization_code("code123", "https://gw.onrender.com", "handoff-sec")
        assert tok is None
        assert "waking up" in err
