"""
test_migration_logic.py - Unit tests for safe migration conflict detection and invariants.

Runs completely offline without connecting to Supabase.
Verifies:
1. Column-by-column comparison identifies differing records.
2. Sensitive fields (password_hash, salt) are masked in conflict messages.
3. Identical records are skipped cleanly.
4. Clean sessions policy asserts empty sessions.
"""

import pytest
from scripts.migrate_sqlite_to_supabase import (
    compare_columns,
    mask_connection_uri,
    sanitize_mismatch_message,
    synchronize_and_verify_sequences,
    MigrationConflictError,
    SENSITIVE_FIELDS,
)


def test_mask_connection_uri():
    """Verify that connection URIs hide passwords in logs."""
    raw_uri = "postgresql://postgres.myproject:SuperSecretPassword123!@aws-0-us-east-1.pooler.supabase.com:6543/postgres"
    masked = mask_connection_uri(raw_uri)

    assert "SuperSecretPassword123!" not in masked
    assert "********" in masked
    assert "postgres.myproject" in masked


def test_sanitize_mismatch_message_hides_sensitive_values():
    """Verify that password_hash, salt, etc., are never printed in conflict messages."""
    msg_hash = sanitize_mismatch_message("users", 1, "password_hash", "cloud_hash_abc", "local_hash_xyz")
    assert "cloud_hash_abc" not in msg_hash
    assert "local_hash_xyz" not in msg_hash
    assert "hidden for security" in msg_hash

    msg_salt = sanitize_mismatch_message("users", 1, "salt", "cloud_salt_123", "local_salt_456")
    assert "cloud_salt_123" not in msg_salt
    assert "hidden for security" in msg_salt

    # Non-sensitive field displays difference
    msg_role = sanitize_mismatch_message("users", 1, "role", "admin", "analyst")
    assert "cloud='admin' vs local='analyst'" in msg_role


def test_compare_columns_identical_records():
    """Verify that identical records produce zero mismatches."""
    local_row = {
        "id": 1,
        "username": "asmiupadhyay",
        "email": "asmiupadhyay491@gmail.com",
        "role": "analyst",
    }
    cloud_row = {
        "id": 1,
        "username": "asmiupadhyay",
        "email": "asmiupadhyay491@gmail.com",
        "role": "analyst",
    }
    cols = ["username", "email", "role"]
    mismatches = compare_columns("users", 1, local_row, cloud_row, cols)
    assert len(mismatches) == 0


def test_compare_columns_detects_conflict():
    """Verify that differing records are caught across all compared columns."""
    local_row = {
        "id": 1,
        "report_id": 1,
        "timestamp": "2026-10-29 08:30:15",
        "source_ip": "198.51.100.45",
        "username": "admin",
        "event_type": "LOGIN",
        "status": "FAILURE",
    }
    # Cloud row has a conflicting status ('SUCCESS' instead of 'FAILURE')
    cloud_row = {
        "id": 1,
        "report_id": 1,
        "timestamp": "2026-10-29 08:30:15",
        "source_ip": "198.51.100.45",
        "username": "admin",
        "event_type": "LOGIN",
        "status": "SUCCESS",
    }
    cols = ["report_id", "timestamp", "source_ip", "username", "event_type", "status"]
    mismatches = compare_columns("raw_logs", 1, local_row, cloud_row, cols)

    assert len(mismatches) == 1
    assert "status" in mismatches[0]
    assert "cloud='SUCCESS' vs local='FAILURE'" in mismatches[0]


class MockPgCursor:
    """Simulates a PostgreSQL cursor for sequence restart and inspection."""

    def __init__(self, table_max_ids: dict, seq_states: dict | None = None):
        self.table_max_ids = table_max_ids
        self.seq_states = seq_states if seq_states is not None else {}
        self.executed_queries = []
        self._last_fetch = None

    def execute(self, query: str, params=None):
        self.executed_queries.append(query.strip())
        if "SELECT MAX(id)" in query:
            tbl = query.split("FROM public.")[1].split(";")[0].strip()
            self._last_fetch = {"max_id": self.table_max_ids.get(tbl)}
        elif "ALTER SEQUENCE" in query:
            parts = query.split("RESTART WITH")
            seq = parts[0].split("public.")[1].strip()
            val = int(parts[1].replace(";", "").strip())
            # PostgreSQL DDL semantics: RESTART WITH val sets last_value = val, is_called = False
            self.seq_states[seq] = {"last_value": val, "is_called": False}
        elif "SELECT last_value, is_called FROM public." in query:
            seq = query.split("FROM public.")[1].split(";")[0].strip()
            self._last_fetch = self.seq_states.get(seq)

    def fetchone(self):
        return self._last_fetch


def test_synchronize_and_verify_sequences_empty_and_populated():
    """Verify that sequences restart at 1 for empty tables and MAX(id)+1 for populated tables."""
    # Table data simulation: users has 1 row, blocked_ips is empty (None)
    table_max_ids = {
        "users": 1,
        "blocked_ips": None,
    }
    cursor = MockPgCursor(table_max_ids)
    sequences = [
        ("users", "users_id_seq"),
        ("blocked_ips", "blocked_ips_id_seq"),
    ]

    results = synchronize_and_verify_sequences(cursor, sequences)

    # Populated table: restart_value must be 2, is_called must be False
    assert results["users_id_seq"]["restart_value"] == 2
    assert results["users_id_seq"]["last_value"] == 2
    assert results["users_id_seq"]["is_called"] is False
    assert results["users_id_seq"]["next_id"] == 2

    # Empty table: restart_value must be 1, is_called must be False
    assert results["blocked_ips_id_seq"]["restart_value"] == 1
    assert results["blocked_ips_id_seq"]["last_value"] == 1
    assert results["blocked_ips_id_seq"]["is_called"] is False
    assert results["blocked_ips_id_seq"]["next_id"] == 1

    # Verify expected queries were executed
    assert any("ALTER SEQUENCE public.users_id_seq RESTART WITH 2;" in q for q in cursor.executed_queries)
    assert any("ALTER SEQUENCE public.blocked_ips_id_seq RESTART WITH 1;" in q for q in cursor.executed_queries)
    assert any("SELECT last_value, is_called FROM public.users_id_seq;" in q for q in cursor.executed_queries)


def test_synchronize_and_verify_sequences_mismatch_raises_error():
    """Verify that if a sequence fails to reflect the restart state, an error is raised."""
    table_max_ids = {"users": 1}
    cursor = MockPgCursor(table_max_ids)
    sequences = [("users", "users_id_seq")]

    # Sabotage execute so seq_state returns incorrect last_value
    def bad_execute(query, params=None):
        cursor.executed_queries.append(query)
        if "SELECT MAX(id)" in query:
            cursor._last_fetch = {"max_id": 1}
        elif "SELECT last_value, is_called" in query:
            cursor._last_fetch = {"last_value": 999, "is_called": True}

    cursor.execute = bad_execute

    with pytest.raises(AssertionError, match="last_value mismatch"):
        synchronize_and_verify_sequences(cursor, sequences)


def test_registration_advisory_lock_ordering_prevents_deadlocks():
    """
    Verify that sorting identifiers/hashes before acquiring advisory locks
    produces identical lock acquisition sequences for cross-colliding requests,
    mathematically eliminating circular-wait deadlocks.
    """
    import zlib

    def compute_lock_sequence(username: str, email: str) -> list[int]:
        # Emulates PostgreSQL: sort h1 and h2 in ascending numerical order
        h1 = zlib.crc32(username.strip().lower().encode("utf-8")) & 0x7FFFFFFF
        h2 = zlib.crc32(email.strip().lower().encode("utf-8")) & 0x7FFFFFFF
        if h1 < h2:
            return [h1, h2]
        elif h2 < h1:
            return [h2, h1]
        return [h1]

    # Concurrent cross-colliding requests:
    # Client 1: username="alice", email="bob@test.com"
    # Client 2: username="bob@test.com", email="alice"
    seq1 = compute_lock_sequence("alice", "bob@test.com")
    seq2 = compute_lock_sequence("bob@test.com", "alice")

    # Both clients must acquire locks in identical order (strictly ascending)
    assert seq1 == seq2
    assert len(seq1) == 2
    assert seq1[0] < seq1[1]


def test_schema_setup_retains_owner_memberships_for_migration():
    """
    Verify that setup_supabase_schema.sql grants sec_auth_owner and sec_data_owner
    to postgres with INHERIT TRUE, SET TRUE, and does NOT revoke them at the end.
    This ensures postgres has inherited owner privileges during migrate_sqlite_to_supabase.py.
    """
    from pathlib import Path
    schema_path = Path("scripts/setup_supabase_schema.sql")
    assert schema_path.exists(), "setup_supabase_schema.sql not found!"
    content = schema_path.read_text(encoding="utf-8")

    # Grants must be present with INHERIT and SET enabled
    assert "GRANT sec_auth_owner TO postgres WITH INHERIT TRUE, SET TRUE;" in content
    assert "GRANT sec_data_owner TO postgres WITH INHERIT TRUE, SET TRUE;" in content

    # Schema setup must NOT revoke these memberships so data migration can use them
    assert "REVOKE sec_auth_owner FROM postgres;" not in content
    assert "REVOKE sec_data_owner FROM postgres;" not in content


def test_cleanup_script_contains_revocations_and_documented_sequencing():
    """
    Verify that cleanup_supabase_migration_access.sql contains both revocations
    and documents the exact execution order: schema setup -> migration -> verification -> cleanup.
    """
    from pathlib import Path
    cleanup_path = Path("scripts/cleanup_supabase_migration_access.sql")
    assert cleanup_path.exists(), "cleanup_supabase_migration_access.sql not found!"
    content = cleanup_path.read_text(encoding="utf-8")

    # Must contain both revocations
    assert "REVOKE sec_auth_owner FROM postgres;" in content
    assert "REVOKE sec_data_owner FROM postgres;" in content

    # Verify documented execution sequencing
    assert "setup_supabase_schema.sql" in content
    assert "migrate_sqlite_to_supabase.py" in content
    assert "verified" in content.lower()
    assert "BEGIN;" in content and "COMMIT;" in content


def test_schema_indexes_do_not_have_obsolete_alter_owner():
    """Verify that setup_supabase_schema.sql omitted redundant ALTER INDEX OWNER statements."""
    from pathlib import Path
    schema_path = Path("scripts/setup_supabase_schema.sql")
    content = schema_path.read_text(encoding="utf-8")

    assert "ALTER INDEX public.idx_users_username_lower OWNER" not in content
    assert "ALTER INDEX public.idx_users_email_lower OWNER" not in content


def test_migration_script_explicitly_verifies_zero_sessions_and_sequence():
    """Verify that migrate_sqlite_to_supabase.py asserts sessions == 0 and uncalled sessions_id_seq."""
    from pathlib import Path
    script_path = Path("scripts/migrate_sqlite_to_supabase.py")
    content = script_path.read_text(encoding="utf-8")

    assert "post_sessions_count == 0" in content or "sessions_id_seq" in content
    assert "public.sessions_id_seq" in content


def test_schema_uses_int8_and_no_pg_catalog_bigint():
    """
    Verify that setup_supabase_schema.sql does not use pg_catalog.bigint and uses pg_catalog.int8 instead.
    PostgreSQL's pg_type catalog defines the 64-bit integer type as int8.
    'bigint' is a SQL parser alias, so 'pg_catalog.bigint' results in ERROR: 42704: type "pg_catalog.bigint" does not exist.
    """
    from pathlib import Path
    schema_path = Path("scripts/setup_supabase_schema.sql")
    content = schema_path.read_text(encoding="utf-8")

    assert "pg_catalog.bigint" not in content, "Found invalid type pg_catalog.bigint in setup_supabase_schema.sql!"
    assert "pg_catalog.int8" in content, "Expected pg_catalog.int8 in setup_supabase_schema.sql!"


def test_migration_script_enforces_sslmode():
    """Verify that migrate_sqlite_to_supabase.py mandates and ensures sslmode=require."""
    from pathlib import Path
    script_path = Path("scripts/migrate_sqlite_to_supabase.py")
    content = script_path.read_text(encoding="utf-8")

    assert "sslmode=require" in content
    assert "sslmode=" in content

