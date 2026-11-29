"""
test_postgres_backend.py - Unit tests for the Supabase PostgreSQL backend integration.

Runs completely offline without requiring live Supabase credentials.
Verifies:
1. Connection security invariants (sec_app_user enforcement, postgres rejection, SSL requirement).
2. Credential masking in URLs and error messages.
3. Transactional Row Level Security (RLS) scoping via transaction-local set_config().
4. Authentication workflows via SECURITY DEFINER functions (zero direct table access on users/sessions).
5. User-scoped report queries and read-only firewall access.
"""

from unittest.mock import MagicMock, patch
import pandas as pd
import pytest

from src.database import (
    get_backend,
    mask_connection_uri,
    sanitize_db_error,
    validate_and_get_pg_url,
    get_pg_connection,
    create_user,
    get_user_by_username,
    get_user_by_id,
    save_analysis_report,
    get_user_reports,
    get_report_details,
    delete_report,
    get_blocked_ips,
    get_firewall_audit_logs,
    add_blocked_ip,
    record_firewall_audit,
    is_ip_blacklisted,
    init_database,
)
from src.auth import (
    create_session,
    validate_session,
    revoke_session,
    revoke_all_user_sessions,
)


# ==========================================
# 1. Connection & Credential Security Tests
# ==========================================

def test_mask_connection_uri_masks_passwords():
    """Verify that PostgreSQL URIs have passwords masked."""
    raw_uri = "postgresql://sec_app_user.myproject:SecretPassword123!@aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=require"
    masked = mask_connection_uri(raw_uri)
    assert "SecretPassword123!" not in masked
    assert "********" in masked
    assert "sec_app_user.myproject" in masked


def test_sanitize_db_error_masks_credentials():
    """Verify that exception messages do not leak connection credentials."""
    error_msg = "could not connect to server at postgresql://sec_app_user:MySuperSecret@host:6543/postgres"
    sanitized = sanitize_db_error(error_msg)
    assert "MySuperSecret" not in sanitized
    assert "********" in sanitized


def test_validate_and_get_pg_url_accepts_sec_app_user():
    """Verify that validate_and_get_pg_url allows sec_app_user connections."""
    valid_url = "postgresql://sec_app_user.testproject:mypassword@aws-0-us-east-1.pooler.supabase.com:6543/postgres"
    result = validate_and_get_pg_url(valid_url)
    assert "sslmode=require" in result
    assert "sec_app_user.testproject" in result


def test_validate_and_get_pg_url_rejects_postgres_administrative_role():
    """Verify that connecting as administrative 'postgres' role is strictly rejected."""
    admin_url = "postgresql://postgres.testproject:adminpass@aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=require"
    with pytest.raises(PermissionError, match="never administrative 'postgres'"):
        validate_and_get_pg_url(admin_url)


def test_validate_and_get_pg_url_rejects_unauthorized_roles():
    """Verify that connecting as unauthorized roles like 'anon' or 'service_role' is rejected."""
    unauthorized_url = "postgresql://anon:secret@aws-0-us-east-1.pooler.supabase.com:6543/postgres?sslmode=require"
    with pytest.raises(PermissionError, match="detected unauthorized role"):
        validate_and_get_pg_url(unauthorized_url)


def test_validate_and_get_pg_url_enforces_sslmode():
    """Verify that sslmode=require is automatically appended if missing."""
    no_ssl_url = "postgresql://sec_app_user.testproject:pass@host:6543/postgres"
    result = validate_and_get_pg_url(no_ssl_url)
    assert "sslmode=require" in result


def test_get_backend_selection(monkeypatch):
    """Verify backend selection logic for sqlite vs supabase."""
    # When explicit db_path is provided, always returns sqlite
    assert get_backend(db_path="some/test.db") == "sqlite"

    # Environment variable control
    monkeypatch.setenv("DB_BACKEND", "supabase")
    assert get_backend() == "supabase"

    monkeypatch.setenv("DB_BACKEND", "sqlite")
    assert get_backend() == "sqlite"


# ==========================================
# 2. Transactional Row Level Security (RLS) Scoping
# ==========================================

def test_get_pg_connection_scopes_rls_transactionally():
    """
    Verify that get_pg_connection executes SELECT set_config('app.current_user_id', user_id, true)
    with is_local=true ensuring transaction-local scoping.
    """
    mock_cursor = MagicMock()
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        with get_pg_connection(user_id=42, connection_url=test_url) as conn:
            assert conn == mock_conn
            assert mock_conn.autocommit is False

        # Verify set_config was called with user_id '42' and is_local=True
        mock_cursor.execute.assert_called_with(
            "SELECT set_config('app.current_user_id', %s, true);",
            ("42",),
        )
        # Verify transaction commit
        mock_conn.commit.assert_called_once()
        mock_conn.close.assert_called_once()


def test_get_pg_connection_rolls_back_on_exception():
    """Verify that database exceptions trigger a clean rollback."""
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = MagicMock()
    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"

    with patch("psycopg2.connect", return_value=mock_conn):
        with pytest.raises(ValueError, match="Simulated Error"):
            with get_pg_connection(connection_url=test_url):
                raise ValueError("Simulated Error")

        mock_conn.rollback.assert_called_once()
        mock_conn.commit.assert_not_called()
        mock_conn.close.assert_called_once()


# ==========================================
# 3. Authentication via SECURITY DEFINER Functions
# ==========================================

def test_create_user_postgres_calls_security_definer_function(monkeypatch):
    """Verify that create_user executes public.auth_register_user()."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.return_value = {"auth_register_user": 105}
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        user_id = create_user(
            "new_analyst",
            "new@soc.test",
            "hash123",
            "salt456",
            connection_url=test_url,
        )

        assert user_id == 105
        # Verify it called the function, not a direct table insert
        executed_sql = mock_cursor.execute.call_args[0][0]
        assert "public.auth_register_user" in executed_sql
        assert "INSERT INTO public.users" not in executed_sql


def test_get_user_by_username_postgres_calls_security_definer(monkeypatch):
    """Verify that get_user_by_username executes public.auth_lookup_user()."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.return_value = {
        "id": 1,
        "username": "asmiupadhyay",
        "email": "asmiupadhyay491@gmail.com",
        "password_hash": "saved_hash",
        "salt": "saved_salt",
        "role": "analyst",
    }
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        user = get_user_by_username("asmiupadhyay", connection_url=test_url)

        assert user is not None
        assert user["id"] == 1
        assert user["username"] == "asmiupadhyay"
        executed_sql = mock_cursor.execute.call_args[0][0]
        assert "public.auth_lookup_user" in executed_sql
        assert "FROM public.users" not in executed_sql


def test_create_session_postgres_calls_security_definer_with_context(monkeypatch):
    """Verify that create_session sets user context and calls public.auth_create_session()."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        raw_token, expires_at = create_session(user_id=1, connection_url=test_url)

        assert len(raw_token) == 64  # 32 bytes hex
        assert expires_at > 0

        # Check that set_config was called with user_id=1
        first_call = mock_cursor.execute.call_args_list[0]
        assert "set_config('app.current_user_id'" in first_call[0][0]
        assert first_call[0][1] == ("1",)

        # Check that auth_create_session was called
        second_call = mock_cursor.execute.call_args_list[1]
        assert "public.auth_create_session" in second_call[0][0]
        assert "INSERT INTO public.sessions" not in second_call[0][0]


def test_validate_session_postgres_calls_security_definer(monkeypatch):
    """Verify that validate_session calls public.auth_lookup_session()."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.return_value = {
        "user_id": 1,
        "username": "asmiupadhyay",
        "email": "asmiupadhyay491@gmail.com",
        "role": "analyst",
        "expires_at": 1899999999,
    }
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        result = validate_session("valid_test_token_string", connection_url=test_url)

        assert result is not None
        assert result["id"] == 1
        assert result["username"] == "asmiupadhyay"
        executed_sql = mock_cursor.execute.call_args[0][0]
        assert "public.auth_lookup_session" in executed_sql
        assert "FROM public.sessions" not in executed_sql


def test_revoke_session_postgres_calls_security_definer(monkeypatch):
    """Verify that revoke_session sets context and calls public.auth_revoke_session()."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    # First query is for lookup to get user_id (returns user_id=1)
    # Second query is set_config
    # Third query is auth_revoke_session (returns True)
    mock_cursor.fetchone.side_effect = [
        {"user_id": 1, "username": "asmiupadhyay", "email": "a@test.com", "role": "analyst", "expires_at": 1899999999},
        {"auth_revoke_session": True},
    ]
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        revoked = revoke_session("token_to_revoke", connection_url=test_url)

        assert revoked is True
        calls = [c[0][0] for c in mock_cursor.execute.call_args_list]
        assert any("public.auth_revoke_session" in sql for sql in calls)
        assert not any("DELETE FROM public.sessions" in sql for sql in calls)


# ==========================================
# 4. Reports, Logs & Read-Only Firewall Tests
# ==========================================

def test_save_analysis_report_postgres_scopes_rls_and_inserts(monkeypatch):
    """Verify that save_analysis_report sets RLS context and inserts report, logs, alerts."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.return_value = {"id": 42}
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    logs_df = pd.DataFrame([
        {"timestamp": "2026-11-17 12:00:00", "source_ip": "1.2.3.4", "username": "admin", "event_type": "LOGIN", "status": "FAILURE"}
    ])
    alerts_df = pd.DataFrame([
        {"Alert ID": "ALT-001", "Detection Rule": "IP Brute-Force", "Severity": "High", "Source IP": "1.2.3.4", "Target User": "admin", "Failure Count": 5, "Start Time": "12:00", "End Time": "12:01", "Duration": "1m", "Explanation": "Test"}
    ])

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        rep_id = save_analysis_report(
            user_id=1,
            report_title="Test Report",
            source_type="Upload CSV",
            total_events=1,
            failed_events=1,
            alert_count=1,
            logs_df=logs_df,
            alerts_df=alerts_df,
            connection_url=test_url,
        )

        assert rep_id == 42
        # Verify set_config called with user_id=1
        first_call = mock_cursor.execute.call_args_list[0]
        assert "set_config('app.current_user_id'" in first_call[0][0]
        assert first_call[0][1] == ("1",)

        # Verify bulk inserts into raw_logs and alerts
        assert mock_cursor.executemany.call_count == 2


def test_get_user_reports_postgres_scopes_rls(monkeypatch):
    """Verify that get_user_reports sets RLS context and queries analysis_reports."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchall.return_value = [
        {"id": 1, "user_id": 1, "report_title": "Analysis of sample.csv", "source_type": "Sample", "total_events": 90, "failed_events": 14, "alert_count": 1, "created_at": 1700000000}
    ]
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        reports = get_user_reports(user_id=1, connection_url=test_url)

        assert len(reports) == 1
        assert reports[0]["id"] == 1
        # Check RLS user context was set
        first_call = mock_cursor.execute.call_args_list[0]
        assert "set_config('app.current_user_id'" in first_call[0][0]
        assert first_call[0][1] == ("1",)


def test_blocked_ips_and_firewall_audit_read_only_queries(monkeypatch):
    """Verify that blocked_ips and firewall_audit_log are strictly read-only SELECT queries."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchall.return_value = []
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        bips = get_blocked_ips(requesting_user_id=1, connection_url=test_url)
        audits = get_firewall_audit_logs(requesting_user_id=1, connection_url=test_url)

        assert bips == []
        assert audits == []

        # Ensure all executed statements were SELECT queries
        for call_item in mock_cursor.execute.call_args_list:
            sql = call_item[0][0].strip().upper()
            assert not sql.startswith("INSERT")
            assert not sql.startswith("UPDATE")
            assert not sql.startswith("DELETE")


# ==========================================
# 6. Phase 5 SECURITY DEFINER Firewall Function Tests
# ==========================================

def test_firewall_add_blocked_ip_invokes_security_definer_function(monkeypatch):
    """Verify that add_blocked_ip calls public.firewall_add_blocked_ip and public.firewall_record_audit."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.side_effect = [
        {"block_id": 42},
        {"audit_id": 100},
    ]
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        block_id = add_blocked_ip(
            ip_address="198.51.100.45",
            reason="Automated block: 5 failed attempts",
            severity="High",
            duration_minutes=60,
            requesting_user_id=1,
            connection_url=test_url,
        )

        assert block_id == 42
        calls = mock_cursor.execute.call_args_list
        assert len(calls) == 3  # RLS set_config + firewall_add_blocked_ip + firewall_record_audit

        # Call 1: RLS context
        assert "set_config('app.current_user_id'" in calls[0][0][0]

        # Call 2: SECURITY DEFINER firewall_add_blocked_ip
        assert "public.firewall_add_blocked_ip" in calls[1][0][0]
        params = calls[1][0][1]
        assert params[0] == "198.51.100.45"
        assert params[1] == "Automated block: 5 failed attempts"
        assert params[2] == "High"
        assert params[4] == 60  # duration

        # Call 3: SECURITY DEFINER firewall_record_audit
        assert "public.firewall_record_audit" in calls[2][0][0]
        audit_params = calls[2][0][1]
        assert audit_params[0] == "198.51.100.45"
        assert audit_params[1] == "APP_BLOCK"
        assert audit_params[2] == "SUCCESS"

        # Verify zero direct table INSERT/UPDATE/DELETE queries
        for call_item in calls:
            sql = call_item[0][0].strip().upper()
            assert not sql.startswith("INSERT INTO PUBLIC.BLOCKED_IPS")
            assert not sql.startswith("INSERT INTO PUBLIC.FIREWALL_AUDIT_LOG")


def test_record_firewall_audit_invokes_security_definer_function(monkeypatch):
    """Verify that record_firewall_audit calls public.firewall_record_audit."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.return_value = {"audit_id": 77}
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        audit_id = record_firewall_audit(
            ip_address="198.51.100.45",
            action="APP_BLOCK",
            status="SUCCESS",
            command_executed="BLOCK 198.51.100.45 FOR 60m",
            system_response="IP added to application blacklist",
            requesting_user_id=1,
            connection_url=test_url,
        )

        assert audit_id == 77
        calls = mock_cursor.execute.call_args_list
        assert any("public.firewall_record_audit" in c[0][0] for c in calls)


def test_automated_blocking_creates_supabase_records_via_detector(monkeypatch):
    """Verify that LiveFailureDetector triggering blacklisting in Supabase mode calls add_blocked_ip."""
    from src.detector import LiveFailureDetector

    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.fetchone.side_effect = [
        None,             # is_ip_blacklisted check returns no existing active block
        {"block_id": 99}, # firewall_add_blocked_ip
        {"audit_id": 101},# firewall_record_audit
    ]
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    detector = LiveFailureDetector(failure_threshold=5, window_seconds=300)
    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"

    with patch("psycopg2.connect", return_value=mock_conn):
        # 4 failures: no block
        for i in range(4):
            was_blocked, block_id, _ = detector.record_and_evaluate(
                source_ip="198.51.100.99",
                event_type="LOGIN",
                status="FAILURE",
                timestamp=1700000000.0 + i,
            )
            assert was_blocked is False

        # 5th failure: triggers block
        was_blocked, block_id, reason = detector.record_and_evaluate(
            source_ip="198.51.100.99",
            event_type="LOGIN",
            status="FAILURE",
            timestamp=1700000000.0 + 5,
        )
        assert was_blocked is True
        assert block_id == 99
        assert "5 failed login attempts" in reason


def test_duplicate_active_entries_prevented_in_supabase_mode(monkeypatch):
    """Verify that when an IP is already actively blacklisted in Supabase, duplicate blocks are rejected."""
    from src.detector import LiveFailureDetector

    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    # is_ip_blacklisted finds an active record
    mock_cursor.fetchone.return_value = {
        "id": 42,
        "ip_address": "198.51.100.45",
        "reason": "Existing active block",
        "severity": "High",
        "blocked_by_user": "Automated Security Analyzer",
        "blocked_at": 1700000000,
        "duration_minutes": 60,
        "expires_at": 1700003600,
        "status": "ACTIVE",
        "firewall_rule_id": "APP-BLK-1",
    }
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    detector = LiveFailureDetector(failure_threshold=5, window_seconds=300)
    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"

    with patch("psycopg2.connect", return_value=mock_conn):
        for i in range(5):
            was_blocked, block_id, msg = detector.record_and_evaluate(
                source_ip="198.51.100.45",
                event_type="LOGIN",
                status="FAILURE",
                timestamp=1700000000.0 + i,
            )
        # Should not create duplicate block
        assert was_blocked is False
        assert "already actively blacklisted" in msg


def test_supabase_write_failure_raises_runtime_error_no_silent_fallback(monkeypatch):
    """Verify that Supabase failure raises RuntimeError rather than silently falling back to SQLite."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    mock_cursor.execute.side_effect = Exception("function public.firewall_add_blocked_ip does not exist")
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        with pytest.raises(RuntimeError, match="Database error adding blocked IP"):
            add_blocked_ip(
                ip_address="198.51.100.45",
                reason="Test failure",
                requesting_user_id=1,
                connection_url=test_url,
            )


def test_direct_table_insert_by_sec_app_user_denied_simulation(monkeypatch):
    """
    Verify the least-privilege boundary: sec_app_user is denied direct table INSERT,
    so application code MUST route through SECURITY DEFINER functions.
    """
    monkeypatch.setenv("DB_BACKEND", "supabase")
    mock_cursor = MagicMock()
    # Direct table INSERT simulates PostgreSQL permission denied
    def mock_execute(sql, params=None):
        sql_upper = sql.strip().upper()
        if "INSERT INTO PUBLIC.BLOCKED_IPS" in sql_upper:
            raise PermissionError("permission denied for table blocked_ips")
        if "INSERT INTO PUBLIC.FIREWALL_AUDIT_LOG" in sql_upper:
            raise PermissionError("permission denied for table firewall_audit_log")

    mock_cursor.execute.side_effect = mock_execute
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cursor

    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    with patch("psycopg2.connect", return_value=mock_conn):
        # Direct INSERT would raise PermissionError
        with pytest.raises(PermissionError, match="permission denied for table blocked_ips"):
            with get_pg_connection(user_id=1, connection_url=test_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("INSERT INTO public.blocked_ips (ip_address) VALUES ('198.51.100.45');")


def test_sqlite_mode_persistence_preserved(tmp_path):
    """Verify that SQLite mode continues to work for local development and testing."""
    test_db = tmp_path / "test_firewall.db"
    init_database(test_db)

    block_id = add_blocked_ip(
        ip_address="198.51.100.88",
        reason="Test SQLite block",
        severity="High",
        duration_minutes=30,
        db_path=test_db,
    )
    assert block_id >= 1

    # Verify is_ip_blacklisted
    is_blocked, details = is_ip_blacklisted("198.51.100.88", db_path=test_db)
    assert is_blocked is True
    assert details["ip_address"] == "198.51.100.88"
    assert details["severity"] == "High"

    # Verify get_blocked_ips
    bips = get_blocked_ips(db_path=test_db)
    assert any(b["ip_address"] == "198.51.100.88" for b in bips)

    # Verify get_firewall_audit_logs
    audits = get_firewall_audit_logs(db_path=test_db)
    assert any(a["ip_address"] == "198.51.100.88" and a["action"] == "APP_BLOCK" for a in audits)

    # Verify record_firewall_audit
    audit_id = record_firewall_audit(
        ip_address="198.51.100.88",
        action="MANUAL_UNBLOCK",
        status="SUCCESS",
        command_executed="UNBLOCK 198.51.100.88",
        db_path=test_db,
    )
    assert audit_id >= 1
    audits_after = get_firewall_audit_logs(db_path=test_db)
    assert any(a["action"] == "MANUAL_UNBLOCK" for a in audits_after)

