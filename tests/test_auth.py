"""
test_auth.py - Unit tests for PBKDF2 password hashing, SHA-256 session tokens, and expiration.
"""

from pathlib import Path
import hashlib
import sqlite3
import pytest
from src.database import init_database, create_user, get_utc_now_timestamp
from src.auth import (
    hash_password,
    verify_password,
    create_session,
    validate_session,
    revoke_session,
    revoke_all_user_sessions,
    purge_expired_sessions,
    SESSION_TTL_SECONDS,
)


@pytest.fixture
def auth_db(tmp_path: Path) -> Path:
    """Create isolated SQLite database for auth tests."""
    db_file = tmp_path / "auth_test.db"
    init_database(db_file)
    return db_file


def test_password_hashing_and_verification():
    """Verify PBKDF2-HMAC-SHA256 password hashing and validation."""
    pwd = "CorrectHorseBatteryStaple123!"
    pwd_hash, salt = hash_password(pwd)

    assert pwd_hash != pwd
    assert len(salt) > 0

    # Verification with correct password
    assert verify_password(pwd, pwd_hash, salt) is True

    # Verification with incorrect password
    assert verify_password("WrongPassword!", pwd_hash, salt) is False
    assert verify_password("", pwd_hash, salt) is False


def test_session_token_hashing_in_db(auth_db: Path):
    """Verify that only the SHA-256 hash of the session token is stored in SQLite."""
    user_id = create_user("sec_analyst", "analyst@org.test", "hash", "salt", db_path=auth_db)

    raw_token, expires_at = create_session(user_id, db_path=auth_db)

    # Inspect the raw SQLite table directly
    conn = sqlite3.connect(str(auth_db))
    cursor = conn.cursor()
    cursor.execute("SELECT session_hash FROM sessions WHERE user_id = ?;", (user_id,))
    stored_hash = cursor.fetchone()[0]
    conn.close()

    expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    # The raw token MUST NOT be stored in SQLite
    assert stored_hash != raw_token
    # The stored hash MUST exactly match SHA-256(raw_token)
    assert stored_hash == expected_hash


def test_session_validation_success(auth_db: Path):
    """Verify that a valid raw token returns the authenticated user dictionary."""
    user_id = create_user("sarah_connor", "sarah@skynet.test", "hash", "salt", db_path=auth_db)
    raw_token, _ = create_session(user_id, db_path=auth_db)

    user_info = validate_session(raw_token, db_path=auth_db)

    assert user_info is not None
    assert user_info["id"] == user_id
    assert user_info["username"] == "sarah_connor"
    assert user_info["email"] == "sarah@skynet.test"


def test_session_7_day_expiry(auth_db: Path):
    """Verify that sessions expire and fail validation after their TTL."""
    user_id = create_user("time_traveler", "tt@chrono.test", "hash", "salt", db_path=auth_db)
    raw_token, _ = create_session(user_id, db_path=auth_db)

    # Manually expire the session in SQLite by setting expires_at to 10 seconds in the past
    past_timestamp = get_utc_now_timestamp() - 10
    session_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    conn = sqlite3.connect(str(auth_db))
    conn.execute("UPDATE sessions SET expires_at = ? WHERE session_hash = ?;", (past_timestamp, session_hash))
    conn.commit()
    conn.close()

    # Expired session must return None
    assert validate_session(raw_token, db_path=auth_db) is None


def test_session_immediate_revocation_logout(auth_db: Path):
    """Verify immediate session revocation upon logout."""
    user_id = create_user("active_analyst", "aa@test.org", "hash", "salt", db_path=auth_db)
    raw_token, _ = create_session(user_id, db_path=auth_db)

    assert validate_session(raw_token, db_path=auth_db) is not None

    # Revoke session (user clicks Logout)
    revoked = revoke_session(raw_token, db_path=auth_db)
    assert revoked is True

    # Immediate check must fail
    assert validate_session(raw_token, db_path=auth_db) is None


def test_revoke_all_user_sessions(auth_db: Path):
    """Verify revoking all active sessions for a user."""
    user_id = create_user("multi_device_user", "multi@test.org", "hash", "salt", db_path=auth_db)
    t1, _ = create_session(user_id, db_path=auth_db)
    t2, _ = create_session(user_id, db_path=auth_db)
    t3, _ = create_session(user_id, db_path=auth_db)

    assert validate_session(t1, db_path=auth_db) is not None
    assert validate_session(t2, db_path=auth_db) is not None
    assert validate_session(t3, db_path=auth_db) is not None

    count = revoke_all_user_sessions(user_id, db_path=auth_db)
    assert count == 3

    assert validate_session(t1, db_path=auth_db) is None
    assert validate_session(t2, db_path=auth_db) is None
    assert validate_session(t3, db_path=auth_db) is None


def test_purge_expired_sessions(auth_db: Path):
    """Verify that purge_expired_sessions removes only expired rows."""
    user_id = create_user("cleanup_test", "clean@test.org", "hash", "salt", db_path=auth_db)
    active_token, _ = create_session(user_id, db_path=auth_db)
    expired_token, _ = create_session(user_id, db_path=auth_db)

    # Set expired_token to the past
    past_ts = get_utc_now_timestamp() - 100
    conn = sqlite3.connect(str(auth_db))
    conn.execute(
        "UPDATE sessions SET expires_at = ? WHERE session_hash = ?;",
        (past_ts, hashlib.sha256(expired_token.encode()).hexdigest()),
    )
    conn.commit()
    conn.close()

    deleted_count = purge_expired_sessions(db_path=auth_db)
    assert deleted_count == 1

    # Active session is still valid
    assert validate_session(active_token, db_path=auth_db) is not None
    # Expired session is gone
    assert validate_session(expired_token, db_path=auth_db) is None
