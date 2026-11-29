"""
test_database.py - Unit tests for SQLite database management and multi-tenant data isolation.
"""

from pathlib import Path
import pytest
import pandas as pd
from src.database import (
    init_database,
    create_user,
    get_user_by_username,
    get_user_by_id,
    save_analysis_report,
    get_user_reports,
    get_report_details,
    delete_report,
)


@pytest.fixture
def test_db(tmp_path: Path) -> Path:
    """Create a temporary isolated SQLite database for testing."""
    db_file = tmp_path / "test_sec.db"
    init_database(db_file)
    return db_file


def test_init_database_creates_all_tables(test_db: Path):
    """Verify that all required tables are initialized."""
    import sqlite3
    conn = sqlite3.connect(str(test_db))
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = {row[0] for row in cursor.fetchall()}
    conn.close()

    expected = {"users", "sessions", "analysis_reports", "raw_logs", "alerts", "blocked_ips", "firewall_audit_log"}
    assert expected.issubset(tables)


def test_create_and_retrieve_user(test_db: Path):
    """Verify user registration and retrieval."""
    user_id = create_user("alice", "alice@test.org", "fake_hash_1", "salt_1", db_path=test_db)
    assert user_id > 0

    user = get_user_by_username("alice", db_path=test_db)
    assert user is not None
    assert user["id"] == user_id
    assert user["email"] == "alice@test.org"
    assert user["role"] == "analyst"

    by_id = get_user_by_id(user_id, db_path=test_db)
    assert by_id["username"] == "alice"


def test_duplicate_username_fails(test_db: Path):
    """Verify that duplicate usernames raise sqlite3.IntegrityError."""
    import sqlite3
    create_user("charlie", "c1@test.org", "h1", "s1", db_path=test_db)
    with pytest.raises(sqlite3.IntegrityError):
        create_user("charlie", "c2@test.org", "h2", "s2", db_path=test_db)


def test_save_and_retrieve_user_reports(test_db: Path):
    """Verify saving analysis reports with associated logs and alerts."""
    user_id = create_user("alice", "alice@test.org", "hash", "salt", db_path=test_db)

    logs_df = pd.DataFrame([
        {"timestamp": "2026-11-13 10:00:00", "source_ip": "192.168.1.1", "username": "alice", "event_type": "LOGIN", "status": "SUCCESS"},
        {"timestamp": "2026-11-13 10:01:00", "source_ip": "198.51.100.2", "username": "admin", "event_type": "LOGIN", "status": "FAILURE"},
    ])
    alerts_df = pd.DataFrame([
        {
            "Alert ID": "ALT-001",
            "Detection Rule": "IP Brute-Force",
            "Severity": "High",
            "Source IP": "198.51.100.2",
            "Target User": "admin",
            "Failure Count": 5,
            "Start Time": "2026-11-13 10:01:00",
            "End Time": "2026-11-13 10:03:00",
            "Duration": "2m 0s",
            "Explanation": "Test alert explanation",
        }
    ])

    report_id = save_analysis_report(
        user_id=user_id,
        report_title="Test Incident Report",
        source_type="CSV Upload",
        total_events=2,
        failed_events=1,
        alert_count=1,
        logs_df=logs_df,
        alerts_df=alerts_df,
        db_path=test_db,
    )

    reports = get_user_reports(user_id, db_path=test_db)
    assert len(reports) == 1
    assert reports[0]["id"] == report_id
    assert reports[0]["report_title"] == "Test Incident Report"

    details = get_report_details(report_id, requesting_user_id=user_id, db_path=test_db)
    assert details is not None
    assert details["logs_count"] == 2
    assert len(details["alerts"]) == 1
    assert details["alerts"][0]["alert_code"] == "ALT-001"


def test_multi_tenant_isolation_reports(test_db: Path):
    """Verify that User A cannot see User B's reports in report listings."""
    alice_id = create_user("alice", "alice@test.org", "hash", "salt", db_path=test_db)
    bob_id = create_user("bob", "bob@test.org", "hash", "salt", db_path=test_db)

    save_analysis_report(alice_id, "Alice Report", "CSV", 10, 2, 1, db_path=test_db)
    save_analysis_report(bob_id, "Bob Report", "CSV", 5, 0, 0, db_path=test_db)

    alice_reports = get_user_reports(alice_id, db_path=test_db)
    bob_reports = get_user_reports(bob_id, db_path=test_db)

    assert len(alice_reports) == 1
    assert alice_reports[0]["report_title"] == "Alice Report"

    assert len(bob_reports) == 1
    assert bob_reports[0]["report_title"] == "Bob Report"


def test_idor_prevention_on_report_details(test_db: Path):
    """Verify that requesting another user's report by ID raises PermissionError (IDOR prevention)."""
    alice_id = create_user("alice", "alice@test.org", "hash", "salt", db_path=test_db)
    bob_id = create_user("bob", "bob@test.org", "hash", "salt", db_path=test_db)

    alice_report_id = save_analysis_report(alice_id, "Alice Confidential Report", "CSV", 50, 10, 3, db_path=test_db)

    # Bob attempts to read Alice's report details
    with pytest.raises(PermissionError) as exc_info:
        get_report_details(alice_report_id, requesting_user_id=bob_id, db_path=test_db)

    assert "Access denied" in str(exc_info.value)


def test_unauthorized_report_deletion_prevented(test_db: Path):
    """Verify that Bob cannot delete Alice's report."""
    alice_id = create_user("alice", "alice@test.org", "hash", "salt", db_path=test_db)
    bob_id = create_user("bob", "bob@test.org", "hash", "salt", db_path=test_db)

    alice_report_id = save_analysis_report(alice_id, "Alice Report", "CSV", 10, 1, 0, db_path=test_db)

    # Bob attempts to delete Alice's report
    deleted = delete_report(alice_report_id, requesting_user_id=bob_id, db_path=test_db)
    assert deleted is False

    # Verify Alice's report is still intact
    alice_reports = get_user_reports(alice_id, db_path=test_db)
    assert len(alice_reports) == 1
