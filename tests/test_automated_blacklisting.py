"""
test_automated_blacklisting.py - Comprehensive Unit & Integration Tests for Phase 5:
Automated IP Blacklisting and Sliding-Window Failure Detection.

Tests:
1. Four failed attempts do not trigger a block.
2. Five failures within five minutes trigger a block.
3. Five failures spread outside the five-minute window do not trigger a block.
4. Successful logins do not increase the failure count.
5. A blocked IP receives HTTP 403 on subsequent login attempts.
6. Duplicate active blacklist entries are prevented.
7. Blacklist persistence works with the existing database abstraction.
8. Localhost (127.0.0.1 and ::1) is never automatically blocked.
"""

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import pytest

from src.auth_gateway import create_auth_app
from src.database import (
    DEFAULT_DB_PATH,
    add_blocked_ip,
    get_blocked_ips,
    get_firewall_audit_logs,
    init_database,
    is_ip_blacklisted,
)
from src.demo_website import create_demo_app, init_demo_database
from src.detector import LiveFailureDetector, parse_timestamp_to_epoch
from src.ingestion_api import DEFAULT_INGESTION_KEY


# ==========================================
# Fixtures
# ==========================================

@pytest.fixture
def test_db(tmp_path: Path):
    """Isolated SQLite database fixture for persistence testing."""
    db_file = tmp_path / "test_sec_analyzer.db"
    init_database(db_file)
    return db_file


@pytest.fixture
def detector():
    """Fresh failure detector fixture."""
    return LiveFailureDetector(failure_threshold=5, window_seconds=300, blacklist_duration_minutes=60)


@pytest.fixture
def analyzer_gateway(tmp_path: Path):
    """Flask test client for Auth Gateway & Ingestion API."""
    db_file = tmp_path / "gateway_test.db"
    init_database(db_file)
    app = create_auth_app(db_path=db_file)
    app.config["TESTING"] = True
    app.config["DB_PATH"] = db_file
    with app.test_client() as client:
        yield client, db_file


@pytest.fixture
def demo_portal(tmp_path: Path):
    """Flask test client for Demo Login Website."""
    demo_db = tmp_path / "demo_portal.db"
    init_demo_database(demo_db)
    app = create_demo_app(db_path=demo_db)
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client, demo_db


# ==========================================
# 1. Four Failed Attempts Do Not Trigger Block
# ==========================================

def test_four_failed_attempts_do_not_trigger_block(detector, test_db):
    """Verify that fewer than 5 failures (e.g. 4) do not trigger an IP block."""
    ip = "198.51.100.50"
    base_time = 1700000000.0

    for i in range(4):
        was_blocked, block_id, msg = detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGIN",
            status="FAILURE",
            timestamp=base_time + (i * 30),
            db_path=test_db,
        )
        assert was_blocked is False
        assert block_id is None
        assert "Failure recorded" in msg

    is_blocked, details = is_ip_blacklisted(ip, db_path=test_db)
    assert is_blocked is False
    assert details is None


# ==========================================
# 2. Five Failures Within 5 Minutes Trigger Block
# ==========================================

def test_five_failures_within_five_minutes_triggers_block(detector, test_db):
    """Verify that exactly 5 failed logins within 5 minutes trigger an automated block."""
    ip = "198.51.100.55"
    base_time = 1700000000.0

    for i in range(4):
        was_blocked, _, _ = detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGIN",
            status="FAILURE",
            timestamp=base_time + (i * 30),
            db_path=test_db,
        )
        assert was_blocked is False

    # 5th attempt within window (2 minutes after start)
    was_blocked, block_id, msg = detector.record_and_evaluate(
        source_ip=ip,
        event_type="LOGIN",
        status="FAILURE",
        timestamp=base_time + 120,
        db_path=test_db,
    )
    assert was_blocked is True
    assert block_id is not None
    assert "Automated block" in msg

    # Verify IP is now actively blacklisted in database
    is_blocked, details = is_ip_blacklisted(ip, db_path=test_db)
    assert is_blocked is True
    assert details["ip_address"] == ip
    assert details["status"] == "ACTIVE"

    # Verify audit log was recorded
    audits = get_firewall_audit_logs(db_path=test_db)
    assert any(a["ip_address"] == ip and a["action"] == "APP_BLOCK" for a in audits)


# ==========================================
# 3. Failures Spread Outside Window Do Not Trigger Block
# ==========================================

def test_five_failures_spread_outside_window_do_not_trigger_block(detector, test_db):
    """Verify that 5 failures spread over > 5 minutes never reach 5 within any 5-minute slice."""
    ip = "198.51.100.60"
    base_time = 1700000000.0
    # Spread attempts 2 minutes apart over 10 minutes:
    # 0m, 2m, 4m, 6m, 8m -> at 6m, 0m has expired; at 8m, 0m & 2m have expired. Max in window is 3.
    times = [base_time, base_time + 120, base_time + 240, base_time + 360, base_time + 480]

    for t in times:
        was_blocked, _, _ = detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGIN",
            status="FAILURE",
            timestamp=t,
            db_path=test_db,
        )
        assert was_blocked is False

    is_blocked, _ = is_ip_blacklisted(ip, db_path=test_db)
    assert is_blocked is False


# ==========================================
# 4. Successful Logins Do Not Increase Failure Count
# ==========================================

def test_successful_logins_do_not_increase_failure_count(detector, test_db):
    """Verify that successful logins and other events (LOGOUT, REGISTRATION) do not count as failures."""
    ip = "198.51.100.65"
    base_time = 1700000000.0

    # 4 failures
    for i in range(4):
        detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGIN",
            status="FAILURE",
            timestamp=base_time + i,
            db_path=test_db,
        )

    # 3 SUCCESS events
    for i in range(3):
        was_blocked, _, _ = detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGIN",
            status="SUCCESS",
            timestamp=base_time + 10 + i,
            db_path=test_db,
        )
        assert was_blocked is False

    # 2 LOGOUT events
    for i in range(2):
        was_blocked, _, _ = detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGOUT",
            status="SUCCESS",
            timestamp=base_time + 20 + i,
            db_path=test_db,
        )
        assert was_blocked is False

    # Failure count must remain strictly at 4
    assert detector.get_failure_count(ip, at_time=base_time + 30) == 4
    is_blocked, _ = is_ip_blacklisted(ip, db_path=test_db)
    assert is_blocked is False


# ==========================================
# 5. Blocked IP Receives HTTP 403 on Subsequent Logins
# ==========================================

def test_blocked_ip_receives_http_403_on_login(demo_portal, tmp_path):
    """Verify that a blacklisted IP receives HTTP 403 on the demo website."""
    client, _ = demo_portal
    blocked_ip = "198.51.100.45"

    with patch("src.demo_website.check_ip_blacklisted", return_value=(True, "Automated block: 5 failed attempts")):
        # GET request to /login with blocked IP
        get_resp = client.get(f"/login?simulated_ip={blocked_ip}")
        assert get_resp.status_code == 403
        assert "Access Denied" in get_resp.text
        assert "Application Blacklist" in get_resp.text
        assert "Automated block" in get_resp.text

        # Direct POST attempt with blocked IP is also rejected with 403 before credential check
        post_resp = client.post(
            "/login",
            data={"username": "alice", "password": "AnyPassword123!", "simulated_ip": blocked_ip},
        )
        assert post_resp.status_code == 403
        assert "Access Denied" in post_resp.text


# ==========================================
# 6. Duplicate Active Blacklist Entries Prevented
# ==========================================

def test_duplicate_active_blacklist_entries_prevented(detector, test_db):
    """Verify that subsequent events from an already-blocked IP do not create duplicate active records."""
    ip = "198.51.100.70"
    base_time = 1700000000.0

    # Trigger block with 5 failures
    for i in range(5):
        detector.record_and_evaluate(
            source_ip=ip,
            event_type="LOGIN",
            status="FAILURE",
            timestamp=base_time + i,
            db_path=test_db,
        )

    # Confirm exactly 1 record in blocked_ips
    records_1 = [r for r in get_blocked_ips(db_path=test_db) if r["ip_address"] == ip]
    assert len(records_1) == 1

    # 6th failure from the same IP
    was_blocked, block_id, msg = detector.record_and_evaluate(
        source_ip=ip,
        event_type="LOGIN",
        status="FAILURE",
        timestamp=base_time + 10,
        db_path=test_db,
    )
    assert was_blocked is False
    assert "already actively blacklisted" in msg

    # Count must remain exactly 1
    records_2 = [r for r in get_blocked_ips(db_path=test_db) if r["ip_address"] == ip]
    assert len(records_2) == 1


# ==========================================
# 7. Blacklist Persistence with Database Abstraction
# ==========================================

def test_blacklist_persistence_with_database_abstraction(test_db):
    """Verify add_blocked_ip, is_ip_blacklisted, and get_blocked_ips persist correctly."""
    ip = "203.0.113.88"
    reason = "Automated test blacklist rule"
    block_id = add_blocked_ip(
        ip_address=ip,
        reason=reason,
        severity="High",
        duration_minutes=30,
        db_path=test_db,
    )
    assert block_id > 0

    # Query status
    is_blocked, details = is_ip_blacklisted(ip, db_path=test_db)
    assert is_blocked is True
    assert details["ip_address"] == ip
    assert details["reason"] == reason
    assert details["status"] == "ACTIVE"

    # Query list
    all_blocked = get_blocked_ips(db_path=test_db)
    assert any(b["ip_address"] == ip for b in all_blocked)


# ==========================================
# 8. Localhost Is Never Automatically Blocked
# ==========================================

def test_localhost_is_never_automatically_blocked(detector, test_db):
    """Verify that localhost addresses (127.0.0.1 and ::1) are never blacklisted during development."""
    loopbacks = ["127.0.0.1", "::1", "localhost"]
    base_time = 1700000000.0

    for loopback in loopbacks:
        for i in range(10):
            was_blocked, block_id, msg = detector.record_and_evaluate(
                source_ip=loopback,
                event_type="LOGIN",
                status="FAILURE",
                timestamp=base_time + i,
                db_path=test_db,
            )
            assert was_blocked is False
            assert block_id is None
            assert "Localhost IP excluded" in msg

        is_blocked, _ = is_ip_blacklisted(loopback, db_path=test_db)
        assert is_blocked is False


# ==========================================
# 9. Failure Detector Memory Cleanup of Expired Entries
# ==========================================

def test_failure_detector_memory_cleanup_of_expired_entries(detector, test_db):
    """Verify that LiveFailureDetector removes expired IP entries when failure history empties."""
    ip1 = "198.51.100.99"
    ip2 = "203.0.113.88"
    base_time = 1700000000.0

    # 1. Record 2 failures for ip1 at base_time
    detector.record_and_evaluate(
        source_ip=ip1,
        event_type="LOGIN",
        status="FAILURE",
        timestamp=base_time,
        db_path=test_db,
    )
    detector.record_and_evaluate(
        source_ip=ip1,
        event_type="LOGIN",
        status="FAILURE",
        timestamp=base_time + 30,
        db_path=test_db,
    )
    assert ip1 in detector._failures
    assert len(detector._failures[ip1]) == 2

    # 2. Advance time past the 5-minute (300s) window to base_time + 400
    future_time = base_time + 400
    count = detector.get_failure_count(ip1, at_time=future_time)
    assert count == 0
    # The IP key should be evicted from the internal dictionary once its history empties
    assert ip1 not in detector._failures

    # 3. Verify eviction during record_and_evaluate cycle for other IPs
    detector.record_and_evaluate(
        source_ip=ip2,
        event_type="LOGIN",
        status="FAILURE",
        timestamp=base_time,
        db_path=test_db,
    )
    assert ip2 in detector._failures

    # New event arrives at future_time for a different IP
    detector.record_and_evaluate(
        source_ip="192.0.2.1",
        event_type="LOGIN",
        status="FAILURE",
        timestamp=future_time,
        db_path=test_db,
    )
    # Stale ip2 must be evicted by the evaluation memory cleanup
    assert ip2 not in detector._failures
    assert "192.0.2.1" in detector._failures

    # 4. Direct cleanup_expired call removes any remaining stale entries
    evicted = detector.cleanup_expired(current_time=future_time + 500)
    assert evicted == 1
    assert len(detector._failures) == 0
