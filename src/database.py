"""
database.py - Unified Persistence Layer for Automated Security Log Analyzer.

Supports dual operating backends:
1. Supabase PostgreSQL (Cloud Production Backend):
   - Connects using restricted role 'sec_app_user' with SSL required.
   - Enforces transaction-local Row Level Security (RLS) via:
     SELECT set_config('app.current_user_id', user_id, true)
   - Executes auth functions via SECURITY DEFINER interfaces.
   - Restricts blocked_ips and firewall_audit_log to read-only access.
2. SQLite (Local / Offline / Test Backend):
   - Thread-safe local file persistence at data/security_analyzer.db.
   - Preserves offline testing capabilities and backward compatibility.

Safety & Security Guarantees:
- Never hardcodes passwords or connection strings.
- Automatically masks credentials in logs, URIs, and exception messages.
- Never uses global session-level set_config.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Generator, Optional
from dotenv import load_dotenv
import pandas as pd
import psycopg2
from psycopg2.extras import RealDictCursor

# Load environment variables from .env file
load_dotenv()

DEFAULT_DB_PATH = Path("data/security_analyzer.db")


# ==========================================
# Credential Masking & Security Helpers
# ==========================================

def mask_connection_uri(uri: str) -> str:
    """Mask credentials in a PostgreSQL connection URI for safe display and logging."""
    if not uri:
        return ""
    return re.sub(r"://([^:]+):([^@]+)@", r"://\1:********@", uri)


def sanitize_db_error(error: Exception | str) -> str:
    """Sanitize database exception strings to prevent leaking credentials in logs."""
    raw = str(error)
    return re.sub(r"://([^:]+):([^@]+)@", r"://\1:********@", raw)


def get_backend(db_path: Optional[Path | str] = None) -> str:
    """
    Determine the active database backend.
    
    If an explicit SQLite path is passed (e.g. during offline unit tests),
    returns 'sqlite'. Otherwise inspects DB_BACKEND and DATABASE_URL from .env.
    """
    if db_path is not None:
        return "sqlite"

    load_dotenv()
    backend_env = os.getenv("DB_BACKEND", "").lower().strip()
    if backend_env in ("supabase", "postgres", "postgresql"):
        return "supabase"
    if backend_env == "sqlite":
        return "sqlite"

    # Default to Supabase if DATABASE_URL is configured; otherwise fallback to SQLite
    if os.getenv("DATABASE_URL"):
        return "supabase"
    return "sqlite"


def validate_and_get_pg_url(custom_url: Optional[str] = None) -> str:
    """
    Retrieve and validate the runtime PostgreSQL connection string.
    
    Security Invariants Enforced:
    1. Must connect using the restricted runtime role 'sec_app_user', NEVER 'postgres'.
    2. Must enforce SSL encryption (sslmode=require).
    3. Credentials must never be logged.
    """
    load_dotenv()
    url = custom_url or os.getenv("DATABASE_URL")
    if not url:
        raise ValueError(
            "DATABASE_URL is not set. Please configure your .env file with the Supabase connection string."
        )

    # 1. Enforce restricted role check: reject administrative 'postgres' role
    match = re.search(r"://([^:@]+)", url)
    if match:
        role = match.group(1).lower()
        if role.startswith("postgres"):
            raise PermissionError(
                "Security Violation: Application must connect using 'sec_app_user', "
                "never administrative 'postgres'."
            )
        if not role.startswith("sec_app_user"):
            raise PermissionError(
                f"Security Violation: Application must connect using 'sec_app_user', "
                f"detected unauthorized role: '{role}'."
            )

    # 2. Enforce SSL requirement
    if "sslmode=" not in url:
        separator = "&" if "?" in url else "?"
        url = f"{url}{separator}sslmode=require"

    return url


def get_utc_now_timestamp() -> int:
    """Return the current UTC time as an integer Unix timestamp (epoch seconds)."""
    return int(datetime.now(timezone.utc).timestamp())


# ==========================================
# Connection Context Managers
# ==========================================

@contextmanager
def get_pg_connection(
    user_id: Optional[int] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> Generator[Any, None, None]:
    """
    Provide a transactional Supabase PostgreSQL connection context.
    
    Security Design:
    - Sets transaction-local RLS / SECURITY DEFINER context via set_config(..., true):
      - app.current_user_id (when user_id is provided)
      - app.current_company_id (when company_id is provided)
      - app.current_website_id (when website_id is provided)
    - Parameter 3 (is_local=true) strictly scopes settings to the current transaction.
    - Transaction commits on clean exit, rolls back on exception.
    """
    pg_url = validate_and_get_pg_url(connection_url)
    try:
        conn = psycopg2.connect(pg_url, cursor_factory=RealDictCursor)
    except Exception as e:
        sanitized_err = sanitize_db_error(e)
        raise ConnectionError(f"Database connection failed: {sanitized_err}") from None

    conn.autocommit = False
    try:
        if user_id is not None or company_id is not None or website_id is not None:
            with conn.cursor() as cur:
                if user_id is not None:
                    cur.execute(
                        "SELECT set_config('app.current_user_id', %s, true);",
                        (str(user_id),),
                    )
                if company_id is not None:
                    cur.execute(
                        "SELECT set_config('app.current_company_id', %s, true);",
                        (str(int(company_id)),),
                    )
                if website_id is not None:
                    cur.execute(
                        "SELECT set_config('app.current_website_id', %s, true);",
                        (str(int(website_id)),),
                    )
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def get_db_connection(
    db_path: Path | str = DEFAULT_DB_PATH,
) -> Generator[sqlite3.Connection, None, None]:
    """Provide a thread-safe SQLite connection context with foreign keys and row factory enabled."""
    db_file = Path(db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_file), check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ==========================================
# Multi-Tenant SQLite Helpers
# ==========================================

def _sqlite_table_exists(cursor: sqlite3.Cursor, table_name: str) -> bool:
    """Return True if the given SQLite table exists."""
    cursor.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1;",
        (table_name,),
    )
    return cursor.fetchone() is not None


def _sqlite_table_columns(cursor: sqlite3.Cursor, table_name: str) -> set[str]:
    """Return the set of column names for a SQLite table."""
    cursor.execute(f"PRAGMA table_info({table_name});")
    return {
        (row["name"] if isinstance(row, sqlite3.Row) else row[1])
        for row in cursor.fetchall()
    }


def _sqlite_has_unique_constraint(
    cursor: sqlite3.Cursor,
    table_name: str,
    expected_cols: tuple[str, ...],
) -> bool:
    """Return True if table_name has a UNIQUE index matching expected_cols in exact order."""
    cursor.execute(f"PRAGMA index_list({table_name});")
    for idx in cursor.fetchall():
        is_unique = idx["unique"] if isinstance(idx, sqlite3.Row) else idx[2]
        if not is_unique:
            continue
        idx_name = idx["name"] if isinstance(idx, sqlite3.Row) else idx[1]
        escaped_idx = idx_name.replace("'", "''")
        cursor.execute(f"PRAGMA index_info('{escaped_idx}');")
        cols = tuple(
            (col["name"] if isinstance(col, sqlite3.Row) else col[2])
            for col in sorted(
                cursor.fetchall(),
                key=lambda c: c["seqno"] if isinstance(c, sqlite3.Row) else c[0],
            )
        )
        if cols == expected_cols:
            return True
    return False


def _build_default_company_identity(user_id: int, username: str) -> tuple[str, str]:
    """Build deterministic default company name and URL-safe slug for a user."""
    clean_username = (username or "").strip() or f"user_{user_id}"
    company_name = f"Organization - {clean_username}"[:150]
    slug_part = re.sub(r"[^a-z0-9]+", "-", clean_username.lower()).strip("-") or "user"
    slug = f"org-{user_id}-{slug_part}"[:100]
    return company_name, slug


def _sqlite_ensure_user_company(
    cursor: sqlite3.Cursor,
    user_id: int,
    now: int,
    create_missing_user: bool = False,
) -> int:
    """Ensure user_id has at least one company membership in SQLite and return company_id."""
    cursor.execute(
        """
        SELECT company_id
        FROM company_memberships
        WHERE user_id = ?
        ORDER BY CASE role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, id ASC
        LIMIT 1;
        """,
        (user_id,),
    )
    row = cursor.fetchone()
    if row:
        return int(row["company_id"])

    cursor.execute("SELECT username, created_at FROM users WHERE id = ? LIMIT 1;", (user_id,))
    user_row = cursor.fetchone()
    if not user_row:
        if not create_missing_user:
            raise ValueError(f"User {user_id} does not exist.")
        default_username = "system_analyst" if int(user_id) == 1 else f"system_user_{user_id}"
        default_email = (
            "system@analyzer.local"
            if int(user_id) == 1
            else f"system_{user_id}@analyzer.local"
        )
        cursor.execute(
            """
            INSERT OR IGNORE INTO users (id, username, email, password_hash, salt, role, created_at)
            VALUES (?, ?, ?, 'disabled', 'disabled', 'analyst', ?);
            """,
            (user_id, default_username, default_email, now),
        )
        cursor.execute("SELECT username, created_at FROM users WHERE id = ? LIMIT 1;", (user_id,))
        user_row = cursor.fetchone()

    username = user_row["username"] if user_row else f"user_{user_id}"
    created_ts = int(user_row["created_at"]) if user_row else now
    company_name, slug = _build_default_company_identity(int(user_id), username)

    cursor.execute("SELECT id FROM companies WHERE LOWER(slug) = LOWER(?) LIMIT 1;", (slug,))
    existing_comp = cursor.fetchone()
    if existing_comp:
        company_id = int(existing_comp["id"])
    else:
        cursor.execute(
            "INSERT INTO companies (name, slug, status, created_at) VALUES (?, ?, 'active', ?);",
            (company_name, slug, created_ts),
        )
        company_id = int(cursor.lastrowid)

    cursor.execute(
        """
        INSERT OR IGNORE INTO company_memberships (company_id, user_id, role, created_at)
        VALUES (?, ?, 'owner', ?);
        """,
        (company_id, user_id, created_ts),
    )
    return company_id


def _sqlite_ensure_demo_website(cursor: sqlite3.Cursor, company_id: int, now: int) -> int:
    """Return an active website for company_id, seeding Acme Demo Customer Portal if none exists."""
    cursor.execute(
        """
        SELECT id
        FROM websites
        WHERE company_id = ?
        ORDER BY CASE environment WHEN 'demo' THEN 0 ELSE 1 END, id ASC
        LIMIT 1;
        """,
        (company_id,),
    )
    row = cursor.fetchone()
    if row:
        return int(row["id"])

    cursor.execute(
        """
        INSERT INTO websites (company_id, name, domain, environment, status, created_at)
        VALUES (?, 'Acme Demo Customer Portal', 'security-analyzer-demo.onrender.com', 'demo', 'active', ?);
        """,
        (company_id, now),
    )
    return int(cursor.lastrowid)


def _sqlite_resolve_tenant_scope(
    cursor: sqlite3.Cursor,
    user_id: int,
    company_id: Optional[int],
    website_id: Optional[int],
    now: int,
    create_missing_user: bool = True,
) -> tuple[int, int]:
    """Resolve and validate (company_id, website_id) for SQLite multi-tenant persistence."""
    if website_id is not None:
        cursor.execute("SELECT company_id FROM websites WHERE id = ? LIMIT 1;", (int(website_id),))
        row = cursor.fetchone()
        if not row:
            raise ValueError(f"Website {website_id} does not exist.")
        site_company_id = int(row["company_id"])
        if company_id is not None and int(company_id) != site_company_id:
            raise ValueError(f"Website {website_id} does not belong to company {company_id}.")
        return site_company_id, int(website_id)

    resolved_company_id = (
        int(company_id)
        if company_id is not None
        else _sqlite_ensure_user_company(cursor, int(user_id), now, create_missing_user=create_missing_user)
    )
    resolved_website_id = _sqlite_ensure_demo_website(cursor, resolved_company_id, now)
    return resolved_company_id, resolved_website_id


def _sqlite_migrate_multi_tenant(cursor: sqlite3.Cursor) -> None:
    """
    Non-destructively upgrade legacy single-tenant SQLite tables and backfill
    existing users, reports, blocked IPs, and firewall audit entries cleanly.
    Safe and idempotent across repeated init_database() calls.
    """
    now = get_utc_now_timestamp()

    # 1. Add missing columns to analysis_reports without touching child raw_logs/alerts FKs
    report_cols = _sqlite_table_columns(cursor, "analysis_reports")
    if "company_id" not in report_cols:
        cursor.execute(
            "ALTER TABLE analysis_reports ADD COLUMN company_id INTEGER REFERENCES companies(id) ON DELETE CASCADE;"
        )
    if "website_id" not in report_cols:
        cursor.execute(
            "ALTER TABLE analysis_reports ADD COLUMN website_id INTEGER REFERENCES websites(id) ON DELETE CASCADE;"
        )

    # 2. Rebuild blocked_ips if upgrading from global UNIQUE(ip_address) to UNIQUE(website_id, ip_address)
    blocked_cols = _sqlite_table_columns(cursor, "blocked_ips")
    has_website_ip_unique = _sqlite_has_unique_constraint(cursor, "blocked_ips", ("website_id", "ip_address"))
    if "company_id" not in blocked_cols or "website_id" not in blocked_cols or not has_website_ip_unique:
        company_expr = "company_id" if "company_id" in blocked_cols else "NULL"
        website_expr = "website_id" if "website_id" in blocked_cols else "NULL"
        cursor.execute(
            """
            CREATE TABLE blocked_ips_v6 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER REFERENCES companies(id) ON DELETE CASCADE,
                website_id INTEGER,
                ip_address TEXT NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                blocked_by_user TEXT NOT NULL,
                blocked_at INTEGER NOT NULL,
                duration_minutes INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                firewall_rule_id TEXT,
                UNIQUE(website_id, ip_address),
                FOREIGN KEY (website_id, company_id) REFERENCES websites(id, company_id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute(
            f"""
            INSERT INTO blocked_ips_v6 (
                id, company_id, website_id, ip_address, reason, severity,
                blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
            )
            SELECT
                id, {company_expr}, {website_expr}, ip_address, reason, severity,
                blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
            FROM blocked_ips;
            """
        )
        cursor.execute("DROP TABLE blocked_ips;")
        cursor.execute("ALTER TABLE blocked_ips_v6 RENAME TO blocked_ips;")

    # 3. Rebuild firewall_audit_log if missing multi-tenant columns
    audit_cols = _sqlite_table_columns(cursor, "firewall_audit_log")
    if "company_id" not in audit_cols or "website_id" not in audit_cols:
        company_expr = "company_id" if "company_id" in audit_cols else "NULL"
        website_expr = "website_id" if "website_id" in audit_cols else "NULL"
        cursor.execute(
            """
            CREATE TABLE firewall_audit_log_v6 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER REFERENCES companies(id) ON DELETE CASCADE,
                website_id INTEGER,
                ip_address TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                command_executed TEXT NOT NULL,
                system_response TEXT,
                executed_at INTEGER NOT NULL,
                FOREIGN KEY (website_id, company_id) REFERENCES websites(id, company_id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute(
            f"""
            INSERT INTO firewall_audit_log_v6 (
                id, company_id, website_id, ip_address, action, status,
                command_executed, system_response, executed_at
            )
            SELECT
                id, {company_expr}, {website_expr}, ip_address, action, status,
                command_executed, system_response, executed_at
            FROM firewall_audit_log;
            """
        )
        cursor.execute("DROP TABLE firewall_audit_log;")
        cursor.execute("ALTER TABLE firewall_audit_log_v6 RENAME TO firewall_audit_log;")

    # 4. Create tenant indexes now that columns are guaranteed present
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_reports_company ON analysis_reports(company_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_reports_company_website ON analysis_reports(company_id, website_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocked_ip ON blocked_ips(ip_address);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocked_status ON blocked_ips(status);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocked_company_website ON blocked_ips(company_id, website_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocked_website_ip ON blocked_ips(website_id, ip_address);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_firewall_audit_company_website ON firewall_audit_log(company_id, website_id);")

    # 5. Backfill each pre-existing user lacking membership into a separate default company
    cursor.execute(
        """
        SELECT u.id
        FROM users u
        WHERE NOT EXISTS (SELECT 1 FROM company_memberships cm WHERE cm.user_id = u.id)
        ORDER BY u.id ASC;
        """
    )
    for row in cursor.fetchall():
        _sqlite_ensure_user_company(cursor, int(row["id"]), now, create_missing_user=False)

    # 6. Backfill analysis_reports.company_id from report author's default company
    cursor.execute(
        """
        UPDATE analysis_reports
        SET company_id = (
            SELECT cm.company_id
            FROM company_memberships cm
            WHERE cm.user_id = analysis_reports.user_id
            ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.id ASC
            LIMIT 1
        )
        WHERE company_id IS NULL;
        """
    )

    # 7. Seed demo website if existing demo stream / blocked IPs / audit rows need backfilling
    cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE company_id IS NULL OR website_id IS NULL;")
    unscoped_blocks = int(cursor.fetchone()[0])
    cursor.execute("SELECT COUNT(*) FROM firewall_audit_log WHERE company_id IS NULL OR website_id IS NULL;")
    unscoped_audits = int(cursor.fetchone()[0])
    cursor.execute(
        "SELECT COUNT(*) FROM analysis_reports WHERE report_title = ? AND website_id IS NULL;",
        (LIVE_STREAM_REPORT_TITLE,),
    )
    unscoped_streams = int(cursor.fetchone()[0])

    if unscoped_blocks > 0 or unscoped_audits > 0 or unscoped_streams > 0:
        demo_company_id: Optional[int] = None
        cursor.execute(
            """
            SELECT company_id FROM analysis_reports
            WHERE report_title = ? AND company_id IS NOT NULL
            ORDER BY id ASC LIMIT 1;
            """,
            (LIVE_STREAM_REPORT_TITLE,),
        )
        stream_row = cursor.fetchone()
        if stream_row:
            demo_company_id = int(stream_row["company_id"])

        if demo_company_id is None:
            cursor.execute(
                """
                SELECT company_id FROM company_memberships
                ORDER BY CASE WHEN user_id = 1 THEN 0 ELSE 1 END, user_id ASC, id ASC
                LIMIT 1;
                """
            )
            member_row = cursor.fetchone()
            if member_row:
                demo_company_id = int(member_row["company_id"])

        if demo_company_id is None:
            cursor.execute("SELECT id FROM companies ORDER BY id ASC LIMIT 1;")
            existing_c = cursor.fetchone()
            if existing_c:
                demo_company_id = int(existing_c["id"])
            else:
                cursor.execute(
                    """
                    INSERT INTO companies (name, slug, status, created_at)
                    VALUES ('Default Demo Organization', 'default-demo-organization', 'active', ?);
                    """,
                    (now,),
                )
                demo_company_id = int(cursor.lastrowid)

        demo_website_id = _sqlite_ensure_demo_website(cursor, demo_company_id, now)

        cursor.execute(
            """
            UPDATE analysis_reports
            SET website_id = ?
            WHERE report_title = ? AND company_id = ? AND website_id IS NULL;
            """,
            (demo_website_id, LIVE_STREAM_REPORT_TITLE, demo_company_id),
        )
        cursor.execute(
            """
            UPDATE blocked_ips
            SET company_id = ?, website_id = ?
            WHERE company_id IS NULL OR website_id IS NULL;
            """,
            (demo_company_id, demo_website_id),
        )
        cursor.execute(
            """
            UPDATE firewall_audit_log
            SET company_id = ?, website_id = ?
            WHERE company_id IS NULL OR website_id IS NULL;
            """,
            (demo_company_id, demo_website_id),
        )


# ==========================================
# Database Initialization
# ==========================================

def init_database(db_path: Optional[Path | str] = None) -> None:
    """
    Initialize database persistence.
    
    In SQLite mode: Creates local tables (including multi-tenant tables),
    applies idempotent legacy upgrades/backfills, foreign keys, and indexes.
    In Supabase mode: Verifies connectivity and schema readiness.
    """
    backend = get_backend(db_path)
    if backend == "supabase":
        # In Supabase mode, schema is managed via migrations/setup_supabase_schema.sql.
        # Verify connection and restricted role access.
        try:
            with get_pg_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT current_user, current_database();")
                    row = cur.fetchone()
                    print(
                        f"[DB] Connected to Supabase ({row['current_database']}) as '{row['current_user']}'"
                    )
        except Exception as e:
            # If not connected yet or in offline development, log note without crashing
            print(f"[DB] Notice: Supabase connection not available ({sanitize_db_error(e)}). Running offline.")
        return

    # SQLite Mode: Initialize tables
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()

        # 1. Users Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                created_at INTEGER NOT NULL
            );
            """
        )

        # 2. Sessions Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_hash TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_hash ON sessions(session_hash);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);")

        # 2b. Multi-Tenant Companies Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS companies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                slug TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
                created_at INTEGER NOT NULL
            );
            """
        )
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_companies_slug_lower ON companies(LOWER(slug));")

        # 2c. Multi-Tenant Company Memberships Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS company_memberships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst' CHECK (role IN ('owner', 'admin', 'analyst')),
                created_at INTEGER NOT NULL,
                UNIQUE(company_id, user_id),
                FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_memberships_user ON company_memberships(user_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_memberships_company ON company_memberships(company_id);")

        # 2d. Multi-Tenant Websites Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS websites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                domain TEXT NOT NULL,
                environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'demo')),
                status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
                created_at INTEGER NOT NULL,
                UNIQUE(id, company_id),
                FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_websites_company_domain_lower ON websites(company_id, LOWER(domain));")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_websites_company ON websites(company_id);")

        # 2e. Multi-Tenant Website API Keys Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS website_api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER NOT NULL,
                website_id INTEGER NOT NULL,
                key_prefix TEXT NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                label TEXT NOT NULL DEFAULT 'Default Key',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER,
                FOREIGN KEY (company_id) REFERENCES companies(id) ON DELETE CASCADE,
                FOREIGN KEY (website_id, company_id) REFERENCES websites(id, company_id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON website_api_keys(key_hash);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_company ON website_api_keys(company_id);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_website ON website_api_keys(website_id);")

        # 3. Analysis Reports Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS analysis_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                company_id INTEGER REFERENCES companies(id) ON DELETE CASCADE,
                website_id INTEGER,
                report_title TEXT NOT NULL,
                source_type TEXT NOT NULL,
                total_events INTEGER NOT NULL,
                failed_events INTEGER NOT NULL,
                alert_count INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (website_id, company_id) REFERENCES websites(id, company_id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_reports_user ON analysis_reports(user_id);")

        # 4. Raw Logs Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS raw_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY (report_id) REFERENCES analysis_reports(id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_report ON raw_logs(report_id);")

        # 5. Security Alerts Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                alert_code TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                target_username TEXT NOT NULL,
                failure_count INTEGER NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT NOT NULL,
                duration TEXT NOT NULL,
                explanation TEXT NOT NULL,
                FOREIGN KEY (report_id) REFERENCES analysis_reports(id) ON DELETE CASCADE
            );
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_report ON alerts(report_id);")

        # 6. Blocked IPs Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER REFERENCES companies(id) ON DELETE CASCADE,
                website_id INTEGER,
                ip_address TEXT NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                blocked_by_user TEXT NOT NULL,
                blocked_at INTEGER NOT NULL,
                duration_minutes INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                firewall_rule_id TEXT,
                UNIQUE(website_id, ip_address),
                FOREIGN KEY (website_id, company_id) REFERENCES websites(id, company_id) ON DELETE CASCADE
            );
            """
        )

        # 7. Firewall Audit Log Table
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS firewall_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company_id INTEGER REFERENCES companies(id) ON DELETE CASCADE,
                website_id INTEGER,
                ip_address TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                command_executed TEXT NOT NULL,
                system_response TEXT,
                executed_at INTEGER NOT NULL,
                FOREIGN KEY (website_id, company_id) REFERENCES websites(id, company_id) ON DELETE CASCADE
            );
            """
        )

        # Apply idempotent multi-tenant upgrade & backfill for legacy SQLite DBs + tenant indexes
        _sqlite_migrate_multi_tenant(cursor)


# ==========================================
# User Management Helpers
# ==========================================

def create_user(
    username: str,
    email: str,
    password_hash: str,
    salt: str,
    role: str = "analyst",
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> int:
    """
    Create a new user account.
    
    In Supabase mode: Calls SECURITY DEFINER function public.auth_register_user().
    In SQLite mode: Executes local parameterized INSERT into users table.
    """
    backend = get_backend(db_path)
    clean_user = username.strip().lower()
    clean_email = email.strip().lower()
    now = get_utc_now_timestamp()

    if backend == "supabase":
        with get_pg_connection(connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.auth_register_user(%s, %s, %s, %s, %s);",
                    (clean_user, clean_email, password_hash, salt, now),
                )
                row = cur.fetchone()
                val = row["auth_register_user"] if isinstance(row, dict) else row[0]
                return int(val)

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (username, email, password_hash, salt, role, created_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (clean_user, clean_email, password_hash, salt, role, now),
        )
        user_id = int(cursor.lastrowid)
        if _sqlite_table_exists(cursor, "companies") and _sqlite_table_exists(cursor, "company_memberships"):
            _sqlite_ensure_user_company(cursor, user_id, now, create_missing_user=False)
        return user_id


def get_user_by_username(
    username: str,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """
    Retrieve user record by username or email.
    
    In Supabase mode: Calls SECURITY DEFINER function public.auth_lookup_user().
    In SQLite mode: Parameterized SELECT on users table.
    """
    backend = get_backend(db_path)
    clean_identifier = username.strip().lower()

    if backend == "supabase":
        with get_pg_connection(connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, password_hash, salt, role
                    FROM public.auth_lookup_user(%s);
                    """,
                    (clean_identifier,),
                )
                row = cur.fetchone()
                return dict(row) if row else None

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, username, email, password_hash, salt, role, created_at
            FROM users
            WHERE username = ? OR email = ?;
            """,
            (clean_identifier, clean_identifier),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_id(
    user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """
    Retrieve user record by user ID.
    
    In Supabase mode: Calls SECURITY DEFINER function public.auth_get_current_user_profile()
    with transaction-scoped app.current_user_id context.
    In SQLite mode: Parameterized SELECT on users table.
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        with get_pg_connection(user_id=user_id, connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, role, created_at
                    FROM public.auth_get_current_user_profile();
                    """
                )
                row = cur.fetchone()
                return dict(row) if row else None

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, email, password_hash, salt, role, created_at FROM users WHERE id = ?;",
            (user_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


# ==========================================
# User-Scoped Analysis Report Helpers
# ==========================================

def save_analysis_report(
    user_id: int,
    report_title: str,
    source_type: str,
    total_events: int,
    failed_events: int,
    alert_count: int,
    logs_df: Optional[pd.DataFrame] = None,
    alerts_df: Optional[pd.DataFrame] = None,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> int:
    """
    Save an analysis report along with its cleaned logs and alerts, scoped to user_id.
    
    In Supabase mode:
    - Sets transaction-scoped app.current_user_id = user_id.
    - Inserts into analysis_reports, raw_logs, alerts governed by RLS.
    In SQLite mode:
    - Executes local transaction with foreign keys.
    """
    backend = get_backend(db_path)
    now = get_utc_now_timestamp()

    if backend == "supabase":
        with get_pg_connection(
            user_id=user_id,
            connection_url=connection_url,
            company_id=company_id,
            website_id=website_id,
        ) as conn:
            with conn.cursor() as cur:
                if company_id is not None:
                    cur.execute(
                        """
                        INSERT INTO public.analysis_reports (user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id;
                        """,
                        (user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, now),
                    )
                else:
                    cur.execute(
                        """
                        INSERT INTO public.analysis_reports (user_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        RETURNING id;
                        """,
                        (user_id, report_title, source_type, total_events, failed_events, alert_count, now),
                    )
                report_row = cur.fetchone()
                report_id = int(report_row["id"] if isinstance(report_row, dict) else report_row[0])

                # Bulk insert raw logs if provided
                if logs_df is not None and not logs_df.empty:
                    log_records = [
                        (
                            report_id,
                            str(row.get("timestamp", "")),
                            str(row.get("source_ip", "")),
                            str(row.get("username", "")),
                            str(row.get("event_type", "LOGIN")),
                            str(row.get("status", "SUCCESS")),
                        )
                        for _, row in logs_df.iterrows()
                    ]
                    cur.executemany(
                        """
                        INSERT INTO public.raw_logs (report_id, timestamp, source_ip, username, event_type, status)
                        VALUES (%s, %s, %s, %s, %s, %s);
                        """,
                        log_records,
                    )

                # Bulk insert alerts if provided
                if alerts_df is not None and not alerts_df.empty:
                    alert_records = [
                        (
                            report_id,
                            str(row.get("Alert ID", "")),
                            str(row.get("Detection Rule", "")),
                            str(row.get("Severity", "Low")),
                            str(row.get("Source IP", "")),
                            str(row.get("Target User", "")),
                            int(row.get("Failure Count", 0)),
                            str(row.get("Start Time", "")),
                            str(row.get("End Time", "")),
                            str(row.get("Duration", "")),
                            str(row.get("Explanation", "")),
                        )
                        for _, row in alerts_df.iterrows()
                    ]
                    cur.executemany(
                        """
                        INSERT INTO public.alerts (report_id, alert_code, rule_name, severity, source_ip, target_username, failure_count, start_time, end_time, duration, explanation)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                        """,
                        alert_records,
                    )

                return report_id

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        report_cols = _sqlite_table_columns(cursor, "analysis_reports")
        if "company_id" in report_cols:
            if website_id is not None:
                resolved_company_id, resolved_website_id = _sqlite_resolve_tenant_scope(
                    cursor, user_id, company_id, website_id, now, create_missing_user=False
                )
            else:
                resolved_company_id = (
                    int(company_id)
                    if company_id is not None
                    else _sqlite_ensure_user_company(cursor, user_id, now, create_missing_user=False)
                )
                resolved_website_id = None
            cursor.execute(
                """
                INSERT INTO analysis_reports (user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (user_id, resolved_company_id, resolved_website_id, report_title, source_type, total_events, failed_events, alert_count, now),
            )
        else:
            cursor.execute(
                """
                INSERT INTO analysis_reports (user_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (user_id, report_title, source_type, total_events, failed_events, alert_count, now),
            )
        report_id = int(cursor.lastrowid)

        # Bulk insert raw logs if provided
        if logs_df is not None and not logs_df.empty:
            log_records = [
                (
                    report_id,
                    str(row.get("timestamp", "")),
                    str(row.get("source_ip", "")),
                    str(row.get("username", "")),
                    str(row.get("event_type", "LOGIN")),
                    str(row.get("status", "SUCCESS")),
                )
                for _, row in logs_df.iterrows()
            ]
            cursor.executemany(
                """
                INSERT INTO raw_logs (report_id, timestamp, source_ip, username, event_type, status)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                log_records,
            )

        # Bulk insert alerts if provided
        if alerts_df is not None and not alerts_df.empty:
            alert_records = [
                (
                    report_id,
                    str(row.get("Alert ID", "")),
                    str(row.get("Detection Rule", "")),
                    str(row.get("Severity", "Low")),
                    str(row.get("Source IP", "")),
                    str(row.get("Target User", "")),
                    int(row.get("Failure Count", 0)),
                    str(row.get("Start Time", "")),
                    str(row.get("End Time", "")),
                    str(row.get("Duration", "")),
                    str(row.get("Explanation", "")),
                )
                for _, row in alerts_df.iterrows()
            ]
            cursor.executemany(
                """
                INSERT INTO alerts (report_id, alert_code, rule_name, severity, source_ip, target_username, failure_count, start_time, end_time, duration, explanation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                alert_records,
            )

        return report_id


def get_user_reports(
    user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> list[dict[str, Any]]:
    """
    Retrieve analysis reports accessible to user_id (or active company_id when specified).
    
    In Supabase mode: Protected by tenant/user RLS policies on public.analysis_reports.
    In SQLite mode: Parameterized query enforcing membership and company/user scoping.
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        with get_pg_connection(
            user_id=user_id,
            connection_url=connection_url,
            company_id=company_id,
            website_id=website_id,
        ) as conn:
            with conn.cursor() as cur:
                if company_id is not None and website_id is not None:
                    cur.execute(
                        """
                        SELECT id, user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at
                        FROM public.analysis_reports
                        WHERE company_id = %s AND website_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (company_id, website_id),
                    )
                elif company_id is not None:
                    cur.execute(
                        """
                        SELECT id, user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at
                        FROM public.analysis_reports
                        WHERE company_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (company_id,),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id, user_id, report_title, source_type, total_events, failed_events, alert_count, created_at
                        FROM public.analysis_reports
                        WHERE user_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (user_id,),
                    )
                return [dict(r) for r in cur.fetchall()]

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        report_cols = _sqlite_table_columns(cursor, "analysis_reports")
        if company_id is not None and "company_id" in report_cols:
            cursor.execute(
                """
                SELECT 1
                FROM company_memberships cm
                JOIN companies c ON c.id = cm.company_id
                WHERE cm.company_id = ? AND cm.user_id = ? AND c.status = 'active'
                LIMIT 1;
                """,
                (int(company_id), int(user_id)),
            )
            if not cursor.fetchone():
                return []

            if website_id is not None:
                cursor.execute(
                    """
                    SELECT id, user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at
                    FROM analysis_reports
                    WHERE company_id = ? AND website_id = ?
                    ORDER BY created_at DESC;
                    """,
                    (int(company_id), int(website_id)),
                )
            else:
                cursor.execute(
                    """
                    SELECT id, user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at
                    FROM analysis_reports
                    WHERE company_id = ?
                    ORDER BY created_at DESC;
                    """,
                    (int(company_id),),
                )
        else:
            cursor.execute(
                """
                SELECT id, user_id, report_title, source_type, total_events, failed_events, alert_count, created_at
                FROM analysis_reports
                WHERE user_id = ?
                ORDER BY created_at DESC;
                """,
                (user_id,),
            )
        return [dict(row) for row in cursor.fetchall()]


def get_report_details(
    report_id: int,
    requesting_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
) -> Optional[dict[str, Any]]:
    """
    Retrieve report details, verifying user or tenant company ownership.
    
    Raises PermissionError if the report exists but is inaccessible to the caller/company.
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        with get_pg_connection(
            user_id=requesting_user_id,
            connection_url=connection_url,
            company_id=company_id,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM public.analysis_reports WHERE id = %s;",
                    (report_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None

                report_data = dict(row)
                if company_id is not None:
                    if report_data.get("company_id") != company_id:
                        raise PermissionError(
                            f"Access denied: Report {report_id} does not belong to company {company_id}."
                        )
                elif report_data["user_id"] != requesting_user_id:
                    raise PermissionError(
                        f"Access denied: Report {report_id} does not belong to user {requesting_user_id}."
                    )

                # Associated alerts
                cur.execute(
                    """
                    SELECT alert_code, rule_name, severity, source_ip, target_username, failure_count, start_time, end_time, duration, explanation
                    FROM public.alerts
                    WHERE report_id = %s
                    ORDER BY id ASC;
                    """,
                    (report_id,),
                )
                report_data["alerts"] = [dict(a) for a in cur.fetchall()]

                # Associated raw logs count
                cur.execute(
                    "SELECT COUNT(*) as count FROM public.raw_logs WHERE report_id = %s;",
                    (report_id,),
                )
                count_row = cur.fetchone()
                report_data["logs_count"] = count_row["count"] if count_row else 0

                return report_data

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM analysis_reports WHERE id = ?;", (report_id,))
        row = cursor.fetchone()
        if not row:
            return None

        report_data = dict(row)
        if company_id is not None:
            cursor.execute(
                """
                SELECT 1
                FROM company_memberships cm
                JOIN companies c ON c.id = cm.company_id
                WHERE cm.company_id = ? AND cm.user_id = ? AND c.status = 'active'
                LIMIT 1;
                """,
                (int(company_id), int(requesting_user_id)),
            )
            if not cursor.fetchone() or report_data.get("company_id") != int(company_id):
                raise PermissionError(
                    f"Access denied: Report {report_id} does not belong to company {company_id}."
                )
        elif report_data["user_id"] != requesting_user_id:
            raise PermissionError(
                f"Access denied: Report {report_id} does not belong to user {requesting_user_id}."
            )

        # Retrieve associated alerts
        cursor.execute(
            """
            SELECT alert_code, rule_name, severity, source_ip, target_username, failure_count, start_time, end_time, duration, explanation
            FROM alerts
            WHERE report_id = ?
            ORDER BY id ASC;
            """,
            (report_id,),
        )
        report_data["alerts"] = [dict(a) for a in cursor.fetchall()]

        # Retrieve associated logs count
        cursor.execute("SELECT COUNT(*) as count FROM raw_logs WHERE report_id = ?;", (report_id,))
        report_data["logs_count"] = cursor.fetchone()["count"]

        return report_data


def delete_report(
    report_id: int,
    requesting_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
) -> bool:
    """
    Delete a report strictly ensuring it belongs to requesting_user_id (and active company_id when set).
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        with get_pg_connection(
            user_id=requesting_user_id,
            connection_url=connection_url,
            company_id=company_id,
        ) as conn:
            with conn.cursor() as cur:
                if company_id is not None:
                    cur.execute(
                        "DELETE FROM public.analysis_reports WHERE id = %s AND company_id = %s;",
                        (report_id, company_id),
                    )
                else:
                    cur.execute(
                        "DELETE FROM public.analysis_reports WHERE id = %s AND user_id = %s;",
                        (report_id, requesting_user_id),
                    )
                return cur.rowcount > 0

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        if company_id is not None:
            cursor.execute(
                """
                SELECT role FROM company_memberships
                WHERE company_id = ? AND user_id = ?
                LIMIT 1;
                """,
                (int(company_id), int(requesting_user_id)),
            )
            member = cursor.fetchone()
            if not member:
                return False
            if member["role"] in ("owner", "admin"):
                cursor.execute(
                    "DELETE FROM analysis_reports WHERE id = ? AND company_id = ?;",
                    (report_id, int(company_id)),
                )
            else:
                cursor.execute(
                    "DELETE FROM analysis_reports WHERE id = ? AND company_id = ? AND user_id = ?;",
                    (report_id, int(company_id), int(requesting_user_id)),
                )
            return cursor.rowcount > 0

        cursor.execute(
            "DELETE FROM analysis_reports WHERE id = ? AND user_id = ?;",
            (report_id, requesting_user_id),
        )
        return cursor.rowcount > 0


# ==========================================
# Read-Only Firewall Monitoring Helpers
# ==========================================

def get_blocked_ips(
    requesting_user_id: int = 1,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> list[dict[str, Any]]:
    """
    Retrieve all blocked IP records (READ-ONLY view for authenticated analysts).
    
    In Supabase mode: Protected by RLS policy blocked_ips_view (SELECT only).
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                connection_url=connection_url,
                company_id=company_id,
                website_id=website_id,
            ) as conn:
                with conn.cursor() as cur:
                    if website_id is not None:
                        cur.execute(
                            """
                            SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                            FROM public.blocked_ips
                            WHERE website_id = %s
                            ORDER BY blocked_at DESC;
                            """,
                            (website_id,),
                        )
                    elif company_id is not None:
                        cur.execute(
                            """
                            SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                            FROM public.blocked_ips
                            WHERE company_id = %s
                            ORDER BY blocked_at DESC;
                            """,
                            (company_id,),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                            FROM public.blocked_ips
                            ORDER BY blocked_at DESC;
                            """
                        )
                    return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            sanitized = sanitize_db_error(e)
            print(f"[DB] Error: Supabase get_blocked_ips query failed: {sanitized}")
            raise RuntimeError(f"Database error retrieving blocked IPs: {sanitized}") from e

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    if Path(target_path).exists():
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            blocked_cols = _sqlite_table_columns(cursor, "blocked_ips")
            if website_id is not None and "website_id" in blocked_cols:
                cursor.execute(
                    """
                    SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                    FROM blocked_ips
                    WHERE website_id = ?
                    ORDER BY blocked_at DESC;
                    """,
                    (int(website_id),),
                )
            elif company_id is not None and "company_id" in blocked_cols:
                cursor.execute(
                    """
                    SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                    FROM blocked_ips
                    WHERE company_id = ?
                    ORDER BY blocked_at DESC;
                    """,
                    (int(company_id),),
                )
            else:
                select_cols = (
                    "id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id"
                    if "website_id" in blocked_cols
                    else "id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id"
                )
                cursor.execute(
                    f"""
                    SELECT {select_cols}
                    FROM blocked_ips
                    ORDER BY blocked_at DESC;
                    """
                )
            return [dict(row) for row in cursor.fetchall()]

    return []


def get_firewall_audit_logs(
    requesting_user_id: int = 1,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> list[dict[str, Any]]:
    """
    Retrieve firewall audit logs (READ-ONLY view for authenticated analysts).
    
    In Supabase mode: Protected by RLS policy firewall_audit_view (SELECT only).
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                connection_url=connection_url,
                company_id=company_id,
                website_id=website_id,
            ) as conn:
                with conn.cursor() as cur:
                    if website_id is not None:
                        cur.execute(
                            """
                            SELECT id, company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at
                            FROM public.firewall_audit_log
                            WHERE website_id = %s
                            ORDER BY executed_at DESC;
                            """,
                            (website_id,),
                        )
                    elif company_id is not None:
                        cur.execute(
                            """
                            SELECT id, company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at
                            FROM public.firewall_audit_log
                            WHERE company_id = %s
                            ORDER BY executed_at DESC;
                            """,
                            (company_id,),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT id, ip_address, action, status, command_executed, system_response, executed_at
                            FROM public.firewall_audit_log
                            ORDER BY executed_at DESC;
                            """
                        )
                    return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            sanitized = sanitize_db_error(e)
            print(f"[DB] Error: Supabase get_firewall_audit_logs query failed: {sanitized}")
            raise RuntimeError(f"Database error retrieving firewall audit logs: {sanitized}") from e

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    if Path(target_path).exists():
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            audit_cols = _sqlite_table_columns(cursor, "firewall_audit_log")
            if website_id is not None and "website_id" in audit_cols:
                cursor.execute(
                    """
                    SELECT id, company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at
                    FROM firewall_audit_log
                    WHERE website_id = ?
                    ORDER BY executed_at DESC;
                    """,
                    (int(website_id),),
                )
            elif company_id is not None and "company_id" in audit_cols:
                cursor.execute(
                    """
                    SELECT id, company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at
                    FROM firewall_audit_log
                    WHERE company_id = ?
                    ORDER BY executed_at DESC;
                    """,
                    (int(company_id),),
                )
            else:
                select_cols = (
                    "id, company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at"
                    if "website_id" in audit_cols
                    else "id, ip_address, action, status, command_executed, system_response, executed_at"
                )
                cursor.execute(
                    f"""
                    SELECT {select_cols}
                    FROM firewall_audit_log
                    ORDER BY executed_at DESC;
                    """
                )
            records = [dict(row) for row in cursor.fetchall()]
            records.sort(key=lambda x: x.get("executed_at", 0), reverse=True)
            return records

    return []


# ==========================================
# Live Event Ingestion & Blacklist Helpers
# ==========================================

LIVE_STREAM_REPORT_TITLE = "Live Demo Authentication Stream"


def record_auth_event(
    timestamp: str,
    source_ip: str,
    username: str,
    event_type: str,
    status: str,
    user_id: int = 1,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> int:
    """
    Persist an incoming live authentication event into raw_logs.
    
    Associates the event with an active 'Live Demo Authentication Stream' report
    in analysis_reports (creating it if it does not already exist).
    
    In Supabase mode: Protected by RLS context (user_id).
    In SQLite mode: Parameterized local insert with foreign keys.
    """
    backend = get_backend(db_path)
    now = get_utc_now_timestamp()
    clean_ip = source_ip.strip()
    clean_user = username.strip()
    clean_status = status.strip().upper()
    clean_event = event_type.strip().upper()

    if backend == "supabase":
        with get_pg_connection(
            user_id=user_id,
            connection_url=connection_url,
            company_id=company_id,
            website_id=website_id,
        ) as conn:
            with conn.cursor() as cur:
                # 1. Find or create live stream report scoped by tenant when provided
                if company_id is not None and website_id is not None:
                    cur.execute(
                        """
                        SELECT id FROM public.analysis_reports
                        WHERE company_id = %s AND website_id = %s AND report_title = %s
                        LIMIT 1;
                        """,
                        (company_id, website_id, LIVE_STREAM_REPORT_TITLE),
                    )
                else:
                    cur.execute(
                        """
                        SELECT id FROM public.analysis_reports
                        WHERE user_id = %s AND report_title = %s
                        LIMIT 1;
                        """,
                        (user_id, LIVE_STREAM_REPORT_TITLE),
                    )
                row = cur.fetchone()
                if row:
                    report_id = int(row["id"] if isinstance(row, dict) else row[0])
                else:
                    if company_id is not None:
                        cur.execute(
                            """
                            INSERT INTO public.analysis_reports (user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                            VALUES (%s, %s, %s, %s, 'Live Ingestion', 0, 0, 0, %s)
                            RETURNING id;
                            """,
                            (user_id, company_id, website_id, LIVE_STREAM_REPORT_TITLE, now),
                        )
                    else:
                        cur.execute(
                            """
                            INSERT INTO public.analysis_reports (user_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                            VALUES (%s, %s, 'Live Ingestion', 0, 0, 0, %s)
                            RETURNING id;
                            """,
                            (user_id, LIVE_STREAM_REPORT_TITLE, now),
                        )
                    new_r = cur.fetchone()
                    report_id = int(new_r["id"] if isinstance(new_r, dict) else new_r[0])

                # 2. Insert into raw_logs
                cur.execute(
                    """
                    INSERT INTO public.raw_logs (report_id, timestamp, source_ip, username, event_type, status)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id;
                    """,
                    (report_id, timestamp, clean_ip, clean_user, clean_event, clean_status),
                )
                log_row = cur.fetchone()
                log_id = int(log_row["id"] if isinstance(log_row, dict) else log_row[0])

                # 3. Increment counters on report
                failed_inc = 1 if clean_status == "FAILURE" else 0
                cur.execute(
                    """
                    UPDATE public.analysis_reports
                    SET total_events = total_events + 1,
                        failed_events = failed_events + %s
                    WHERE id = %s;
                    """,
                    (failed_inc, report_id),
                )
                return log_id

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        report_cols = _sqlite_table_columns(cursor, "analysis_reports")

        if "company_id" in report_cols:
            resolved_company_id, resolved_website_id = _sqlite_resolve_tenant_scope(
                cursor, user_id, company_id, website_id, now, create_missing_user=True
            )
            cursor.execute(
                """
                SELECT id FROM analysis_reports
                WHERE company_id = ? AND website_id = ? AND report_title = ?
                LIMIT 1;
                """,
                (resolved_company_id, resolved_website_id, LIVE_STREAM_REPORT_TITLE),
            )
            row = cursor.fetchone()
            if row:
                report_id = int(row["id"])
            else:
                cursor.execute(
                    """
                    INSERT INTO analysis_reports (user_id, company_id, website_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                    VALUES (?, ?, ?, ?, 'Live Ingestion', 0, 0, 0, ?);
                    """,
                    (user_id, resolved_company_id, resolved_website_id, LIVE_STREAM_REPORT_TITLE, now),
                )
                report_id = int(cursor.lastrowid)
        else:
            # Legacy fallback if called against un-migrated SQLite file
            cursor.execute("SELECT id FROM users WHERE id = ?;", (user_id,))
            if not cursor.fetchone():
                cursor.execute(
                    """
                    INSERT OR IGNORE INTO users (id, username, email, password_hash, salt, role, created_at)
                    VALUES (?, 'system_analyst', 'system@analyzer.local', 'disabled', 'disabled', 'analyst', ?);
                    """,
                    (user_id, now),
                )

            cursor.execute(
                """
                SELECT id FROM analysis_reports
                WHERE user_id = ? AND report_title = ?
                LIMIT 1;
                """,
                (user_id, LIVE_STREAM_REPORT_TITLE),
            )
            row = cursor.fetchone()
            if row:
                report_id = int(row["id"])
            else:
                cursor.execute(
                    """
                    INSERT INTO analysis_reports (user_id, report_title, source_type, total_events, failed_events, alert_count, created_at)
                    VALUES (?, ?, 'Live Ingestion', 0, 0, 0, ?);
                    """,
                    (user_id, LIVE_STREAM_REPORT_TITLE, now),
                )
                report_id = int(cursor.lastrowid)

        # Insert raw log
        cursor.execute(
            """
            INSERT INTO raw_logs (report_id, timestamp, source_ip, username, event_type, status)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (report_id, timestamp, clean_ip, clean_user, clean_event, clean_status),
        )
        log_id = int(cursor.lastrowid)

        # Update report counts
        failed_inc = 1 if clean_status == "FAILURE" else 0
        cursor.execute(
            """
            UPDATE analysis_reports
            SET total_events = total_events + 1,
                failed_events = failed_events + ?
            WHERE id = ?;
            """,
            (failed_inc, report_id),
        )
        return log_id


def is_ip_blacklisted(
    ip_address: str,
    requesting_user_id: int = 1,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> tuple[bool, Optional[dict[str, Any]]]:
    """
    Check whether an IP address is actively blacklisted.
    
    Returns (True, details_dict) if currently blocked, or (False, None) if clean.
    """
    backend = get_backend(db_path)
    now = get_utc_now_timestamp()
    clean_ip = ip_address.strip()

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                connection_url=connection_url,
                company_id=company_id,
                website_id=website_id,
            ) as conn:
                with conn.cursor() as cur:
                    if website_id is not None:
                        cur.execute(
                            """
                            SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                            FROM public.blocked_ips
                            WHERE website_id = %s AND ip_address = %s AND status = 'ACTIVE' AND expires_at > %s
                            LIMIT 1;
                            """,
                            (website_id, clean_ip, now),
                        )
                    elif company_id is not None:
                        cur.execute(
                            """
                            SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                            FROM public.blocked_ips
                            WHERE company_id = %s AND ip_address = %s AND status = 'ACTIVE' AND expires_at > %s
                            LIMIT 1;
                            """,
                            (company_id, clean_ip, now),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                            FROM public.blocked_ips
                            WHERE ip_address = %s AND status = 'ACTIVE' AND expires_at > %s
                            LIMIT 1;
                            """,
                            (clean_ip, now),
                        )
                    row = cur.fetchone()
                    if row:
                        return True, dict(row)
                    return False, None
        except Exception as e:
            sanitized = sanitize_db_error(e)
            print(f"[DB] Error: Supabase blacklist check failed: {sanitized}")
            raise RuntimeError(f"Database error checking blacklist: {sanitized}") from e

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    if Path(target_path).exists():
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            blocked_cols = _sqlite_table_columns(cursor, "blocked_ips")
            if website_id is not None and "website_id" in blocked_cols:
                cursor.execute(
                    """
                    SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                    FROM blocked_ips
                    WHERE website_id = ? AND ip_address = ? AND status = 'ACTIVE' AND expires_at > ?
                    LIMIT 1;
                    """,
                    (int(website_id), clean_ip, now),
                )
            elif company_id is not None and "company_id" in blocked_cols:
                cursor.execute(
                    """
                    SELECT id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id
                    FROM blocked_ips
                    WHERE company_id = ? AND ip_address = ? AND status = 'ACTIVE' AND expires_at > ?
                    LIMIT 1;
                    """,
                    (int(company_id), clean_ip, now),
                )
            else:
                select_cols = (
                    "id, company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id"
                    if "website_id" in blocked_cols
                    else "id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id"
                )
                cursor.execute(
                    f"""
                    SELECT {select_cols}
                    FROM blocked_ips
                    WHERE ip_address = ? AND status = 'ACTIVE' AND expires_at > ?
                    LIMIT 1;
                    """,
                    (clean_ip, now),
                )
            row = cursor.fetchone()
            if row:
                return True, dict(row)
    return False, None


def record_firewall_audit(
    ip_address: str,
    action: str = "APP_BLOCK",
    status: str = "SUCCESS",
    command_executed: str = "",
    system_response: Optional[str] = "IP added to application blacklist",
    executed_at: Optional[int] = None,
    requesting_user_id: int = 1,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> int:
    """
    Record an action in the firewall_audit_log table.

    In Supabase mode: Invokes public.firewall_record_audit() SECURITY DEFINER function.
    In SQLite mode: Inserts directly into local firewall_audit_log table.
    """
    backend = get_backend(db_path)
    now = executed_at if executed_at is not None else get_utc_now_timestamp()
    clean_ip = ip_address.strip()
    clean_action = action.strip()
    clean_status = status.strip()

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                connection_url=connection_url,
                company_id=company_id,
                website_id=website_id,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT public.firewall_record_audit(
                            %s, %s, %s, %s, %s, %s
                        ) AS audit_id;
                        """,
                        (clean_ip, clean_action, clean_status, command_executed, system_response, now),
                    )
                    row = cur.fetchone()
                    audit_id = int(row["audit_id"] if isinstance(row, dict) else row[0])
                    return audit_id
        except Exception as e:
            sanitized = sanitize_db_error(e)
            print(f"[DB] Error: Supabase firewall audit write failed: {sanitized}")
            raise RuntimeError(f"Database error recording firewall audit: {sanitized}") from e

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        audit_cols = _sqlite_table_columns(cursor, "firewall_audit_log")
        if "company_id" in audit_cols and "website_id" in audit_cols:
            resolved_company_id, resolved_website_id = _sqlite_resolve_tenant_scope(
                cursor, requesting_user_id, company_id, website_id, now, create_missing_user=True
            )
            cursor.execute(
                """
                INSERT INTO firewall_audit_log (company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (resolved_company_id, resolved_website_id, clean_ip, clean_action, clean_status, command_executed, system_response, now),
            )
        else:
            cursor.execute(
                """
                INSERT INTO firewall_audit_log (ip_address, action, status, command_executed, system_response, executed_at)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                (clean_ip, clean_action, clean_status, command_executed, system_response, now),
            )
        return int(cursor.lastrowid)


def add_blocked_ip(
    ip_address: str,
    reason: str,
    severity: str = "High",
    blocked_by_user: str = "Automated Security Analyzer",
    duration_minutes: int = 60,
    firewall_rule_id: Optional[str] = None,
    requesting_user_id: int = 1,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    company_id: Optional[int] = None,
    website_id: Optional[int] = None,
) -> int:
    """
    Add an IP to the blocked_ips table and record in firewall_audit_log.
    (Application-level blacklist for automated brute-force protection).

    In Supabase mode: Invokes public.firewall_add_blocked_ip() and
    public.firewall_record_audit() via SECURITY DEFINER functions.
    In SQLite mode: Inserts directly into local SQLite database (website-scoped).
    """
    backend = get_backend(db_path)
    now = get_utc_now_timestamp()
    expires_at = now + (duration_minutes * 60)
    clean_ip = ip_address.strip()
    rule_id = firewall_rule_id or f"APP-BLK-{clean_ip}-{now}"

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                connection_url=connection_url,
                company_id=company_id,
                website_id=website_id,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT public.firewall_add_blocked_ip(
                            %s, %s, %s, %s, %s, %s, %s, %s
                        ) AS block_id;
                        """,
                        (clean_ip, reason, severity, blocked_by_user, duration_minutes, rule_id, now, expires_at),
                    )
                    row = cur.fetchone()
                    block_id = int(row["block_id"] if isinstance(row, dict) else row[0])

                    cur.execute(
                        """
                        SELECT public.firewall_record_audit(
                            %s, %s, %s, %s, %s, %s
                        ) AS audit_id;
                        """,
                        (clean_ip, "APP_BLOCK", "SUCCESS", f"BLOCK {clean_ip} FOR {duration_minutes}m", "IP added to application blacklist", now),
                    )
                    return block_id
        except Exception as e:
            sanitized = sanitize_db_error(e)
            print(f"[DB] Error: Supabase add_blocked_ip failed: {sanitized}")
            raise RuntimeError(f"Database error adding blocked IP: {sanitized}") from e

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        blocked_cols = _sqlite_table_columns(cursor, "blocked_ips")
        if "website_id" in blocked_cols and "company_id" in blocked_cols:
            resolved_company_id, resolved_website_id = _sqlite_resolve_tenant_scope(
                cursor, requesting_user_id, company_id, website_id, now, create_missing_user=True
            )
            cursor.execute(
                """
                INSERT INTO blocked_ips (company_id, website_id, ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                ON CONFLICT(website_id, ip_address) DO UPDATE
                SET company_id = excluded.company_id,
                    status = 'ACTIVE',
                    reason = excluded.reason,
                    severity = excluded.severity,
                    blocked_by_user = excluded.blocked_by_user,
                    blocked_at = excluded.blocked_at,
                    duration_minutes = excluded.duration_minutes,
                    expires_at = excluded.expires_at,
                    firewall_rule_id = excluded.firewall_rule_id;
                """,
                (
                    resolved_company_id,
                    resolved_website_id,
                    clean_ip,
                    reason,
                    severity,
                    blocked_by_user,
                    now,
                    duration_minutes,
                    expires_at,
                    rule_id,
                ),
            )
            block_id = int(cursor.lastrowid)

            cursor.execute(
                """
                INSERT INTO firewall_audit_log (company_id, website_id, ip_address, action, status, command_executed, system_response, executed_at)
                VALUES (?, ?, ?, 'APP_BLOCK', 'SUCCESS', ?, 'IP added to application blacklist', ?);
                """,
                (
                    resolved_company_id,
                    resolved_website_id,
                    clean_ip,
                    f"BLOCK {clean_ip} FOR {duration_minutes}m",
                    now,
                ),
            )
            return block_id

        cursor.execute(
            """
            INSERT INTO blocked_ips (ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
            ON CONFLICT(ip_address) DO UPDATE
            SET status = 'ACTIVE', expires_at = excluded.expires_at, reason = excluded.reason;
            """,
            (clean_ip, reason, severity, blocked_by_user, now, duration_minutes, expires_at, rule_id),
        )
        block_id = int(cursor.lastrowid)

        cursor.execute(
            """
            INSERT INTO firewall_audit_log (ip_address, action, status, command_executed, system_response, executed_at)
            VALUES (?, 'APP_BLOCK', 'SUCCESS', ?, 'IP added to application blacklist', ?);
            """,
            (clean_ip, f"BLOCK {clean_ip} FOR {duration_minutes}m", now),
        )
        return block_id

