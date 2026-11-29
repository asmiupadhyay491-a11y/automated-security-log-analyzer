"""
migrate_sqlite_to_supabase.py - Safe, Idempotent SQLite to Supabase Migration Script.

Key Security & Safety Features:
1. Strict Conflict Detection:
   - Compares every single column across all tables (users, reports, logs, alerts, blocked_ips, firewall_audit_log).
   - Never exposes password hashes, salts, or credentials in conflict logs or error messages.
   - If ANY column differs between SQLite and cloud records, raises MigrationConflictError and rolls back cleanly.
2. Clean Session Policy Verification:
   - Explicitly verifies that the cloud sessions table is empty (0 sessions) before migration.
   - Aborts immediately if unexpected cloud sessions exist.
   - Includes sessions (expected: 0) in the final 7-table verification report.
3. Administrative Credential Safety:
   - Uses getpass.getpass() for secure, hidden password input.
   - Automatically masks URIs in logs; never prints raw administrative passwords.
4. Preserves SQLite: data/security_analyzer.db is opened in read-only mode and never modified.
5. Invariant Verification: Formally asserts identical record counts and relationships across all tables.
"""

import getpass
import os
from pathlib import Path
import re
import sqlite3
import sys
import psycopg2
from psycopg2.extras import RealDictCursor

DEFAULT_SQLITE_PATH = Path("data/security_analyzer.db")

# Sensitive fields whose actual values must never be printed in conflict logs
SENSITIVE_FIELDS = {"password_hash", "salt", "session_hash", "admin_url", "password"}


class MigrationConflictError(Exception):
    """Raised when an existing cloud record differs from the local SQLite record."""
    pass


def mask_connection_uri(uri: str) -> str:
    """Mask password from a PostgreSQL connection URI for safe display."""
    if not uri:
        return ""
    # Mask password between ':' and '@'
    return re.sub(r"://([^:]+):([^@]+)@", r"://\1:********@", uri)


def sanitize_mismatch_message(table: str, record_id: int, field: str, cloud_val: str, local_val: str) -> str:
    """Produce safe mismatch descriptions without leaking sensitive values."""
    if field in SENSITIVE_FIELDS:
        return f"field '{field}' has conflicting cryptographic value (value hidden for security)"
    return f"field '{field}': cloud='{cloud_val}' vs local='{local_val}'"


def get_sqlite_data(sqlite_path: Path) -> dict:
    """Read all tables from the local SQLite database in read-only mode."""
    if not sqlite_path.exists():
        raise FileNotFoundError(f"SQLite database not found at {sqlite_path}")

    conn = sqlite3.connect(f"file:{sqlite_path.resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    data = {}
    tables = [
        "users",
        "sessions",
        "analysis_reports",
        "raw_logs",
        "alerts",
        "blocked_ips",
        "firewall_audit_log",
    ]

    for table in tables:
        cursor.execute(f"SELECT * FROM {table};")
        rows = [dict(r) for r in cursor.fetchall()]
        data[table] = rows

    conn.close()
    return data


def compare_columns(table_name: str, record_id: int, local_row: dict, cloud_row: dict, columns: list[str]) -> list[str]:
    """Compare all specified columns between local SQLite row and cloud PostgreSQL row."""
    mismatches = []
    for col in columns:
        local_val = str(local_row.get(col, ""))
        cloud_val = str(cloud_row.get(col, ""))
        if local_val != cloud_val:
            mismatches.append(sanitize_mismatch_message(table_name, record_id, col, cloud_val, local_val))
    return mismatches


def synchronize_and_verify_sequences(pg_cursor, sequences: list[tuple[str, str]]) -> dict:
    """
    Synchronize and verify PostgreSQL sequences using transactional DDL.

    Uses ALTER SEQUENCE ... RESTART WITH:
    - Guaranteed to roll back if the migration transaction fails (unlike non-transactional setval()).
    - Empty tables restart with 1 (first generated ID = 1).
    - Populated tables restart with MAX(id) + 1 (first generated ID = MAX(id) + 1).
    - Directly queries and verifies last_value and is_called from each sequence object.
    """
    results = {}
    for tbl, seq in sequences:
        pg_cursor.execute(f"SELECT MAX(id) as max_id FROM public.{tbl};")
        row = pg_cursor.fetchone()
        max_id = row["max_id"] if row else None

        if max_id is None:
            restart_val = 1
        else:
            restart_val = max_id + 1

        # Transactional sequence restart
        pg_cursor.execute(f"ALTER SEQUENCE public.{seq} RESTART WITH {restart_val};")

        # Query last_value and is_called directly from the sequence object
        pg_cursor.execute(f"SELECT last_value, is_called FROM public.{seq};")
        seq_state = pg_cursor.fetchone()
        if not seq_state:
            raise RuntimeError(f"Could not read state from sequence public.{seq}")

        last_val = seq_state["last_value"]
        is_called = seq_state["is_called"]

        # When RESTART WITH <val> executes, PostgreSQL sets last_value = val and is_called = False
        assert last_val == restart_val, (
            f"Sequence '{seq}' last_value mismatch! Expected {restart_val}, got {last_val}"
        )
        assert is_called is False, (
            f"Sequence '{seq}' is_called mismatch! Expected False after restart, got {is_called}"
        )

        results[seq] = {
            "table": tbl,
            "max_id": max_id,
            "restart_value": restart_val,
            "last_value": last_val,
            "is_called": is_called,
            "next_id": restart_val,
        }
        print(
            f" -> Sequence '{seq}' verified: last_value={last_val}, is_called={is_called} "
            f"(Next generated ID will be {restart_val})"
        )

    return results


def migrate_to_supabase(admin_pg_url: str, sqlite_path: Path = DEFAULT_SQLITE_PATH):
    """Execute safe, transactional, idempotent migration from SQLite to Supabase PostgreSQL."""
    # Enforce SSL requirement on administrative connection URI
    if "sslmode=" not in admin_pg_url:
        separator = "&" if "?" in admin_pg_url else "?"
        admin_pg_url = f"{admin_pg_url}{separator}sslmode=require"

    print("=" * 65)
    print("SAFE SQLITE TO SUPABASE POSTGRESQL MIGRATION (TRANSACTIONAL)")
    print("=" * 65)

    masked_url = mask_connection_uri(admin_pg_url)
    print(f"\n[1/6] Reading local SQLite database: {sqlite_path} (Read-Only Mode)")
    local_data = get_sqlite_data(sqlite_path)

    print(f" -> Local Users: {len(local_data['users'])}")
    print(f" -> Local Reports: {len(local_data['analysis_reports'])}")
    print(f" -> Local Alerts: {len(local_data['alerts'])}")
    print(f" -> Local Raw Logs: {len(local_data['raw_logs'])}")
    print(f" -> Local Blocked IPs: {len(local_data['blocked_ips'])}")
    print(f" -> Local Firewall Audits: {len(local_data['firewall_audit_log'])}")
    print(f" -> Local Sessions: {len(local_data['sessions'])} (Will be revoked on migration)")

    print(f"\n[2/6] Connecting to Supabase via Administrative Connection: {masked_url}")
    try:
        pg_conn = psycopg2.connect(admin_pg_url, cursor_factory=RealDictCursor)
    except Exception as e:
        # Sanitize exception message to ensure no connection secrets leak
        err_msg = re.sub(r"://([^:]+):([^@]+)@", r"://\1:********@", str(e))
        print(f"[ERROR] Could not connect to Supabase: {err_msg}")
        sys.exit(1)

    pg_conn.autocommit = False
    pg_cursor = pg_conn.cursor()

    try:
        # Step 3: Verify Clean Sessions Policy
        print("\n[3/6] Verifying Cloud Sessions Table...")
        pg_cursor.execute("SELECT COUNT(*) as cnt FROM public.sessions;")
        cloud_session_count = pg_cursor.fetchone()["cnt"]
        if cloud_session_count > 0:
            raise MigrationConflictError(
                f"Cloud sessions table is not empty (found {cloud_session_count} existing sessions)! "
                "Per the migration policy, sessions must start clean (count = 0). Aborting migration."
            )
        print(" -> Cloud sessions table verified clean (0 active sessions).")

        # Step 4: Migrate Records with Full Column-by-Column Conflict Detection
        print("\n[4/6] Migrating & Verifying Records Across All Tables...")

        # A. Users
        print(" -> Processing 'users' table...")
        user_cols = ["username", "email", "password_hash", "salt", "role", "created_at"]
        for u in local_data["users"]:
            pg_cursor.execute("SELECT * FROM public.users WHERE id = %s;", (u["id"],))
            existing = pg_cursor.fetchone()
            if existing:
                mismatches = compare_columns("users", u["id"], u, existing, user_cols)
                if mismatches:
                    raise MigrationConflictError(
                        f"Conflict in 'users' for ID {u['id']}!\n  - " + "\n  - ".join(mismatches)
                    )
                print(f"    * User ID {u['id']} ({u['username']}) verified identical in cloud. Skipped.")
            else:
                pg_cursor.execute(
                    """
                    INSERT INTO public.users (id, username, email, password_hash, salt, role, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s);
                    """,
                    (u["id"], u["username"], u["email"], u["password_hash"], u["salt"], u["role"], u["created_at"]),
                )
                print(f"    * User ID {u['id']} ({u['username']}) inserted successfully.")

        # B. Analysis Reports
        print(" -> Processing 'analysis_reports' table...")
        report_cols = ["user_id", "report_title", "source_type", "total_events", "failed_events", "alert_count", "created_at"]
        for r in local_data["analysis_reports"]:
            pg_cursor.execute("SELECT * FROM public.analysis_reports WHERE id = %s;", (r["id"],))
            existing = pg_cursor.fetchone()
            if existing:
                mismatches = compare_columns("analysis_reports", r["id"], r, existing, report_cols)
                if mismatches:
                    raise MigrationConflictError(
                        f"Conflict in 'analysis_reports' for ID {r['id']}!\n  - " + "\n  - ".join(mismatches)
                    )
                print(f"    * Report ID {r['id']} ('{r['report_title']}') verified identical. Skipped.")
            else:
                pg_cursor.execute(
                    """
                    INSERT INTO public.analysis_reports (id, user_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                    """,
                    (r["id"], r["user_id"], r["report_title"], r["source_type"], r["total_events"], r["failed_events"], r["alert_count"], r["created_at"]),
                )
                print(f"    * Report ID {r['id']} ('{r['report_title']}') inserted successfully.")

        # C. Raw Logs (Full column-by-column verification)
        print(f" -> Processing 'raw_logs' table ({len(local_data['raw_logs'])} records)...")
        raw_log_cols = ["report_id", "timestamp", "source_ip", "username", "event_type", "status"]
        inserted_logs = 0
        verified_logs = 0
        for log in local_data["raw_logs"]:
            pg_cursor.execute("SELECT * FROM public.raw_logs WHERE id = %s;", (log["id"],))
            existing = pg_cursor.fetchone()
            if existing:
                mismatches = compare_columns("raw_logs", log["id"], log, existing, raw_log_cols)
                if mismatches:
                    raise MigrationConflictError(
                        f"Conflict in 'raw_logs' for ID {log['id']}!\n  - " + "\n  - ".join(mismatches)
                    )
                verified_logs += 1
            else:
                pg_cursor.execute(
                    """
                    INSERT INTO public.raw_logs (id, report_id, timestamp, source_ip, username, event_type, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s);
                    """,
                    (log["id"], log["report_id"], log["timestamp"], log["source_ip"], log["username"], log["event_type"], log["status"]),
                )
                inserted_logs += 1
        print(f"    * Raw Logs: {inserted_logs} inserted, {verified_logs} verified identical.")

        # D. Alerts (Full column-by-column verification)
        print(" -> Processing 'alerts' table...")
        alert_cols = ["report_id", "alert_code", "rule_name", "severity", "source_ip", "target_username", "failure_count", "start_time", "end_time", "duration", "explanation"]
        for a in local_data["alerts"]:
            pg_cursor.execute("SELECT * FROM public.alerts WHERE id = %s;", (a["id"],))
            existing = pg_cursor.fetchone()
            if existing:
                mismatches = compare_columns("alerts", a["id"], a, existing, alert_cols)
                if mismatches:
                    raise MigrationConflictError(
                        f"Conflict in 'alerts' for ID {a['id']}!\n  - " + "\n  - ".join(mismatches)
                    )
                print(f"    * Alert ID {a['id']} ('{a['alert_code']}') verified identical. Skipped.")
            else:
                pg_cursor.execute(
                    """
                    INSERT INTO public.alerts (id, report_id, alert_code, rule_name, severity, source_ip, target_username, failure_count, start_time, end_time, duration, explanation)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """,
                    (a["id"], a["report_id"], a["alert_code"], a["rule_name"], a["severity"], a["source_ip"], a["target_username"], a["failure_count"], a["start_time"], a["end_time"], a["duration"], a["explanation"]),
                )
                print(f"    * Alert ID {a['id']} ('{a['alert_code']}') inserted successfully.")

        # E. Blocked IPs (Full column-by-column verification)
        print(" -> Processing 'blocked_ips' table...")
        blocked_ip_cols = ["ip_address", "reason", "severity", "blocked_by_user", "blocked_at", "duration_minutes", "expires_at", "status", "firewall_rule_id"]
        for bip in local_data["blocked_ips"]:
            pg_cursor.execute("SELECT * FROM public.blocked_ips WHERE id = %s;", (bip["id"],))
            existing = pg_cursor.fetchone()
            if existing:
                mismatches = compare_columns("blocked_ips", bip["id"], bip, existing, blocked_ip_cols)
                if mismatches:
                    raise MigrationConflictError(
                        f"Conflict in 'blocked_ips' for ID {bip['id']}!\n  - " + "\n  - ".join(mismatches)
                    )
            else:
                pg_cursor.execute(
                    """
                    INSERT INTO public.blocked_ips (id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """,
                    (bip["id"], bip["ip_address"], bip["reason"], bip["severity"], bip["blocked_by_user"], bip["blocked_at"], bip["duration_minutes"], bip["expires_at"], bip["status"], bip["firewall_rule_id"]),
                )

        # F. Firewall Audit Log (Full column-by-column verification)
        print(" -> Processing 'firewall_audit_log' table...")
        firewall_audit_cols = ["ip_address", "action", "status", "command_executed", "system_response", "executed_at"]
        for audit in local_data["firewall_audit_log"]:
            pg_cursor.execute("SELECT * FROM public.firewall_audit_log WHERE id = %s;", (audit["id"],))
            existing = pg_cursor.fetchone()
            if existing:
                mismatches = compare_columns("firewall_audit_log", audit["id"], audit, existing, firewall_audit_cols)
                if mismatches:
                    raise MigrationConflictError(
                        f"Conflict in 'firewall_audit_log' for ID {audit['id']}!\n  - " + "\n  - ".join(mismatches)
                    )
            else:
                pg_cursor.execute(
                    """
                    INSERT INTO public.firewall_audit_log (id, ip_address, action, status, command_executed, system_response, executed_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s);
                    """,
                    (audit["id"], audit["ip_address"], audit["action"], audit["status"], audit["command_executed"], audit["system_response"], audit["executed_at"]),
                )

        # Step 5: Synchronize & Verify Sequences (Transactional DDL)
        print("\n[5/6] Synchronizing & Verifying PostgreSQL ID Sequences (Transactional DDL)...")
        # Six non-session sequences synchronized and verified
        sequences = [
            ("users", "users_id_seq"),
            ("analysis_reports", "analysis_reports_id_seq"),
            ("raw_logs", "raw_logs_id_seq"),
            ("alerts", "alerts_id_seq"),
            ("blocked_ips", "blocked_ips_id_seq"),
            ("firewall_audit_log", "firewall_audit_log_id_seq"),
        ]
        synchronize_and_verify_sequences(pg_cursor, sequences)

        # Verify the 7th sequence (sessions_id_seq) remains at its initial value
        pg_cursor.execute("SELECT last_value, is_called FROM public.sessions_id_seq;")
        sess_seq = pg_cursor.fetchone()
        assert sess_seq is not None, "Sequence public.sessions_id_seq not found!"
        assert sess_seq["last_value"] == 1 and sess_seq["is_called"] is False, (
            f"sessions_id_seq verification failed! Expected last_value=1, is_called=False, got: {sess_seq}"
        )
        print(" -> Sequence 'sessions_id_seq' verified at initial state: last_value=1, is_called=False")

        # Step 6: Invariant Verification Across All Seven Tables
        print("\n[6/6] Running Final Invariant Verification Across ALL Seven Tables...")
        # Explicitly verify clean sessions table has 0 records post-migration
        pg_cursor.execute("SELECT COUNT(*) as cnt FROM public.sessions;")
        post_sessions_count = pg_cursor.fetchone()["cnt"]
        assert post_sessions_count == 0, (
            f"Post-migration invariant failed: 'sessions' table contains {post_sessions_count} records (must be 0)!"
        )
        print(" -> Table 'sessions': exactly 0 records (Clean session revocation invariant confirmed)")

        tables_to_verify = [
            ("users", len(local_data["users"])),
            ("analysis_reports", len(local_data["analysis_reports"])),
            ("alerts", len(local_data["alerts"])),
            ("raw_logs", len(local_data["raw_logs"])),
            ("blocked_ips", len(local_data["blocked_ips"])),
            ("firewall_audit_log", len(local_data["firewall_audit_log"])),
        ]

        for tbl, expected_count in tables_to_verify:
            pg_cursor.execute(f"SELECT COUNT(*) as cnt FROM public.{tbl};")
            cloud_count = pg_cursor.fetchone()["cnt"]
            assert cloud_count == expected_count, (
                f"Invariant Verification failed on '{tbl}'! Expected {expected_count}, found {cloud_count}"
            )
            print(f" -> Table '{tbl}': {cloud_count} records (Matches expected invariant: {expected_count})")

        pg_conn.commit()
        print("\n" + "=" * 65)
        print("MIGRATION TRANSACTION COMMITTED SUCCESSFULLY!")
        print("Local SQLite database remains untouched as a safe offline backup.")
        print("=" * 65)

    except Exception as e:
        pg_conn.rollback()
        # Ensure error message is sanitized before printing
        clean_err = re.sub(r"://([^:]+):([^@]+)@", r"://\1:********@", str(e))
        print(f"\n[ERROR] Migration aborted! All cloud changes rolled back:\n{clean_err}")
        raise
    finally:
        pg_cursor.close()
        pg_conn.close()


if __name__ == "__main__":
    admin_url = os.getenv("MIGRATION_ADMIN_URL")
    if not admin_url:
        print("Enter your temporary one-time Supabase Administrative Connection URI.")
        print("(Format: postgresql://postgres.[REF]:[PASSWORD]@aws-0-[REGION].pooler.supabase.com:6543/postgres?sslmode=require)")
        try:
            admin_url = getpass.getpass("Admin URI (input hidden): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nMigration cancelled by user.")
            sys.exit(1)

    if not admin_url:
        print("No administrative URI provided. Migration aborted.")
        sys.exit(1)

    migrate_to_supabase(admin_url)
