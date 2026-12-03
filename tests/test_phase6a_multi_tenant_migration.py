"""Unit and schema security tests for Phase 6A multi-tenant database migration."""

from pathlib import Path
import re
import sqlite3
import sys

import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.auth import hash_password  # noqa: E402
from src.database import (  # noqa: E402
    add_blocked_ip,
    create_user,
    get_blocked_ips,
    get_db_connection,
    get_firewall_audit_logs,
    init_database,
    is_ip_blacklisted,
    record_auth_event,
    record_firewall_audit,
    save_analysis_report,
)

PHASE6_SQL_PATH = PROJECT_ROOT / "scripts" / "migration_phase6_multi_tenant.sql"


def _read_phase6_sql() -> str:
    return PHASE6_SQL_PATH.read_text(encoding="utf-8")


# ==========================================
# PostgreSQL Migration Script Security Tests
# ==========================================


def test_pg_migration_transactional_and_run_once_guard():
    """Migration must be wrapped in BEGIN/COMMIT and abort if already applied."""
    sql = _read_phase6_sql()
    non_comment = "\n".join(
        line for line in sql.splitlines() if not line.strip().startswith("--")
    ).strip()

    assert non_comment.startswith("BEGIN;"), "Migration must start with BEGIN;"
    assert non_comment.endswith("COMMIT;"), "Migration must end with COMMIT;"

    # Ensure upfront run-once safety guard inspects both new tables and altered columns
    guard_match = re.search(
        r"BEGIN;\s*DO \$\$(.*?)\$\$;\s*GRANT sec_auth_owner, sec_data_owner TO postgres",
        non_comment,
        flags=re.DOTALL,
    )
    assert guard_match is not None, "Upfront DO $$ run-once guard must execute before privilege escalation"
    guard_body = guard_match.group(1)
    for tbl in ("public.companies", "public.company_memberships", "public.websites", "public.website_api_keys"):
        assert tbl in guard_body
    assert "information_schema.columns" in guard_body
    assert "RAISE EXCEPTION" in guard_body


def test_pg_migration_uses_int8_and_qualifies_catalog_types():
    """All PG 64-bit integer casts/signatures under search_path='' must use pg_catalog.int8."""
    sql = _read_phase6_sql()
    assert "pg_catalog.bigint" not in sql.lower()
    assert "pg_catalog.int8" in sql


def test_pg_migration_all_functions_lock_search_path_and_set_least_privilege():
    """Every function in migration script must set search_path='', assign owner, and limit EXECUTE."""
    sql = _read_phase6_sql()
    func_blocks = re.findall(
        r"CREATE OR REPLACE FUNCTION public\.([a-zA-Z0-9_]+)\s*\((.*?)\)\s*RETURNS\s+(.*?)\$\$(.*?)\$\$\s*LANGUAGE plpgsql\s+(STABLE|VOLATILE)\s+(SECURITY DEFINER|SECURITY INVOKER)\s+SET search_path = '';\s*ALTER FUNCTION public\.\1\s*\(.*?\)\s*OWNER TO (sec_auth_owner|sec_data_owner);",
        sql,
        flags=re.DOTALL,
    )

    expected_funcs = {
        "current_app_company_id": "sec_auth_owner",
        "current_app_website_id": "sec_auth_owner",
        "current_user_is_company_member": "sec_auth_owner",
        "current_user_can_modify_report": "sec_auth_owner",
        "website_validate_domain": "sec_auth_owner",
        "auth_register_user": "sec_auth_owner",
        "auth_register_company_and_user": "sec_auth_owner",
        "auth_lookup_session_with_company": "sec_auth_owner",
        "website_create": "sec_auth_owner",
        "website_update": "sec_auth_owner",
        "website_issue_api_key": "sec_auth_owner",
        "website_rotate_api_key": "sec_auth_owner",
        "website_revoke_api_key": "sec_auth_owner",
        "website_list_api_keys": "sec_auth_owner",
        "api_authenticate_website_key": "sec_auth_owner",
        "api_resolve_demo_website": "sec_auth_owner",
        "company_list_for_current_user": "sec_auth_owner",
        "company_list_members": "sec_auth_owner",
        "company_add_member": "sec_auth_owner",
        "company_update_member_role": "sec_auth_owner",
        "company_remove_member": "sec_auth_owner",
        "firewall_add_blocked_ip": "sec_data_owner",
        "firewall_record_audit": "sec_data_owner",
    }

    parsed = {name: (sec_mode, owner) for name, _, _, _, _, sec_mode, owner in func_blocks}
    assert set(parsed.keys()) == set(expected_funcs.keys())

    for fn_name, expected_owner in expected_funcs.items():
        sec_mode, actual_owner = parsed[fn_name]
        assert actual_owner == expected_owner
        if not fn_name.startswith("current_app_"):
            assert sec_mode == "SECURITY DEFINER"

        assert re.search(rf"GRANT EXECUTE ON FUNCTION public\.{fn_name}\(.*?\)\s+TO sec_app_user;", sql, flags=re.DOTALL)
        assert re.search(
            rf"REVOKE ALL ON FUNCTION public\.{fn_name}\(.*?\)\s+FROM PUBLIC, anon, authenticated, service_role;",
            sql,
            flags=re.DOTALL,
        )


def test_pg_migration_table_privileges_rls_and_cleanup_order():
    """Verify strict table revocations, tenant RLS, composite FKs, and privilege cleanup order."""
    sql = _read_phase6_sql()

    # Credential table strictly denied to sec_app_user
    assert "REVOKE ALL ON public.website_api_keys FROM sec_app_user;" in sql
    assert "REVOKE ALL ON SEQUENCE public.website_api_keys_id_seq FROM sec_app_user;" in sql
    assert "GRANT SELECT ON public.companies, public.company_memberships, public.websites TO sec_app_user;" in sql
    assert "GRANT INSERT" not in sql
    assert "GRANT UPDATE" not in sql
    assert "GRANT DELETE" not in sql

    # Composite FK and per-website blocked_ips uniqueness
    assert "UNIQUE (id, company_id)" in sql
    assert "FOREIGN KEY (website_id, company_id) REFERENCES public.websites(id, company_id)" in sql
    assert "ADD CONSTRAINT uq_blocked_ips_website_ip UNIQUE (website_id, ip_address);" in sql
    assert "ON CONFLICT (website_id, ip_address) DO UPDATE" in sql

    # Strict tenant RLS enablement & old policy replacement
    for table_name in ("companies", "company_memberships", "websites", "website_api_keys"):
        assert f"ALTER TABLE public.{table_name} ENABLE ROW LEVEL SECURITY;" in sql
    for old_policy in (
        "reports_user_isolation",
        "alerts_user_isolation",
        "logs_user_isolation",
        "blocked_ips_view",
        "firewall_audit_view",
    ):
        assert f"DROP POLICY IF EXISTS {old_policy}" in sql

    for new_policy in (
        "companies_member_view",
        "memberships_member_view",
        "websites_member_view",
        "reports_tenant_select",
        "reports_tenant_insert",
        "reports_tenant_update",
        "reports_tenant_delete",
        "alerts_tenant_isolation",
        "logs_tenant_isolation",
        "blocked_ips_tenant_view",
        "firewall_audit_tenant_view",
    ):
        assert f"CREATE POLICY {new_policy}" in sql

    # Temporary privileges revoked strictly before COMMIT
    grant_idx = sql.index(
        "GRANT sec_auth_owner, sec_data_owner TO postgres WITH INHERIT TRUE, SET TRUE GRANTED BY CURRENT_USER;"
    )
    revoke_schema_idx = sql.index("REVOKE CREATE ON SCHEMA public FROM sec_auth_owner, sec_data_owner, postgres;")
    revoke_roles_idx = sql.index(
        "REVOKE sec_auth_owner, sec_data_owner FROM postgres GRANTED BY CURRENT_USER;"
    )
    commit_idx = sql.rindex("COMMIT;")
    assert grant_idx < revoke_schema_idx < revoke_roles_idx < commit_idx


def test_pg_migration_firewall_context_grants_to_sec_data_owner():
    """Verify sec_data_owner receives EXECUTE on tenant context helpers after creation & PUBLIC revoke."""
    sql = _read_phase6_sql()

    grant_company = "GRANT EXECUTE ON FUNCTION public.current_app_company_id() TO sec_data_owner;"
    grant_website = "GRANT EXECUTE ON FUNCTION public.current_app_website_id() TO sec_data_owner;"
    assert grant_company in sql
    assert grant_website in sql

    # Grants must appear strictly after function definitions and PUBLIC revocations
    create_company_idx = sql.index("CREATE OR REPLACE FUNCTION public.current_app_company_id()")
    create_website_idx = sql.index("CREATE OR REPLACE FUNCTION public.current_app_website_id()")
    revoke_company_idx = sql.index("REVOKE ALL ON FUNCTION public.current_app_company_id() FROM PUBLIC, anon, authenticated, service_role;")
    revoke_website_idx = sql.index("REVOKE ALL ON FUNCTION public.current_app_website_id() FROM PUBLIC, anon, authenticated, service_role;")
    grant_company_idx = sql.index(grant_company)
    grant_website_idx = sql.index(grant_website)
    post_check_idx = sql.index("has_function_privilege('sec_data_owner', 'public.current_app_company_id()', 'EXECUTE')")

    assert max(create_company_idx, revoke_company_idx) < grant_company_idx < post_check_idx
    assert max(create_website_idx, revoke_website_idx) < grant_website_idx < post_check_idx

    # Ensure firewall_add_blocked_ip & firewall_record_audit remain owned by sec_data_owner
    assert "OWNER TO sec_data_owner;" in sql
    # Ensure no broad PUBLIC / anon / authenticated / service_role grants exist anywhere
    assert not re.search(r"\bGRANT\b.*?\bTO\s+(?:PUBLIC|anon|authenticated|service_role)\b", sql, flags=re.IGNORECASE)
    # Ensure sec_data_owner receives only schema temp privilege, FK REFERENCES, and context helper EXECUTE
    sec_data_grants = re.findall(r"GRANT\s+([^\n;]+?)\s+TO\s+[^\n;]*\bsec_data_owner\b[^\n;]*;", sql)
    assert set(sec_data_grants) == {
        "USAGE, CREATE ON SCHEMA public",
        "REFERENCES ON public.companies, public.websites",
        "EXECUTE ON FUNCTION public.current_app_company_id()",
        "EXECUTE ON FUNCTION public.current_app_website_id()",
    }


def test_pg_migration_separated_report_policies_and_owner_takeover():
    """Verify separated analysis_reports RLS policies allow owner handover updates and block analyst deletes."""
    sql = _read_phase6_sql()

    # Old FOR ALL policy dropped and replaced with separated SELECT/INSERT/UPDATE/DELETE policies
    assert "DROP POLICY IF EXISTS reports_user_isolation ON public.analysis_reports;" in sql
    assert "CREATE POLICY reports_tenant_isolation" not in sql

    update_match = re.search(
        r"CREATE POLICY reports_tenant_update ON public\.analysis_reports\s+FOR UPDATE\s+USING\s*\((.*?)\)\s*WITH CHECK\s*\((.*?)\);",
        sql,
        flags=re.DOTALL,
    )
    assert update_match is not None
    # UPDATE checks company isolation & current_user_can_modify_report (not strict user_id = current_app_user_id())
    assert "company_id = public.current_app_company_id()" in update_match.group(1)
    assert "public.current_user_can_modify_report(company_id, user_id)" in update_match.group(1)
    assert "user_id = public.current_app_user_id()" not in update_match.group(2)

    delete_match = re.search(
        r"CREATE POLICY reports_tenant_delete ON public\.analysis_reports\s+FOR DELETE\s+USING\s*\((.*?)\);",
        sql,
        flags=re.DOTALL,
    )
    assert delete_match is not None
    assert "company_id = public.current_app_company_id()" in delete_match.group(1)
    assert "public.current_user_can_modify_report(company_id, user_id)" in delete_match.group(1)

    helper_match = re.search(
        r"CREATE OR REPLACE FUNCTION public\.current_user_can_modify_report.*?\$\$(.*?)\$\$ LANGUAGE plpgsql",
        sql,
        flags=re.DOTALL,
    )
    assert helper_match is not None
    helper_body = helper_match.group(1)
    assert "v_role IN ('owner', 'admin')" in helper_body
    assert "p_report_user_id IS NOT NULL AND p_report_user_id = v_user_id" in helper_body
    assert "c.status = 'active'" in helper_body


def test_pg_migration_consistent_website_domain_validation():
    """Verify website_create and website_update both enforce shared SQL domain hostname validation."""
    sql = _read_phase6_sql()

    validator_match = re.search(
        r"CREATE OR REPLACE FUNCTION public\.website_validate_domain.*?\$\$(.*?)\$\$ LANGUAGE plpgsql",
        sql,
        flags=re.DOTALL,
    )
    assert validator_match is not None
    v_body = validator_match.group(1)
    assert "pg_catalog.char_length(v_clean) > 255" in v_body
    assert "pg_catalog.char_length(v_host_part) > 253" in v_body
    assert "v_port_num < 1 OR v_port_num > 65535" in v_body

    create_match = re.search(
        r"CREATE OR REPLACE FUNCTION public\.website_create.*?\$\$(.*?)\$\$ LANGUAGE plpgsql",
        sql,
        flags=re.DOTALL,
    )
    update_match = re.search(
        r"CREATE OR REPLACE FUNCTION public\.website_update.*?\$\$(.*?)\$\$ LANGUAGE plpgsql",
        sql,
        flags=re.DOTALL,
    )
    assert create_match is not None and update_match is not None
    assert "public.website_validate_domain(p_domain)" in create_match.group(1)
    assert "public.website_validate_domain(p_domain)" in update_match.group(1)


def test_pg_migration_post_check_uses_pg_proconfig_empty_search_path_format():
    """Verify Section 8 function-count check uses PostgreSQL's proconfig format search_path="" and lists all 23 functions."""
    sql = _read_phase6_sql()

    assert "'search_path=\"\"' = ANY (p.proconfig)" in sql
    assert "'search_path=' = ANY (p.proconfig)" not in sql

    assert "IF v_func_cnt != 23 THEN" in sql
    fn_block_match = re.search(
        r"INTO v_func_cnt\s+FROM pg_catalog\.pg_proc p.*?WHERE n\.nspname = 'public'\s+AND p\.proname IN \((.*?)\)\s+AND 'search_path=\"\"' = ANY \(p\.proconfig\)\s+AND \((.*?)\);",
        sql,
        flags=re.DOTALL,
    )
    assert fn_block_match is not None

    checked_names = set(re.findall(r"'([a-zA-Z0-9_]+)'", fn_block_match.group(1)))
    expected_23 = {
        "current_app_company_id",
        "current_app_website_id",
        "current_user_is_company_member",
        "current_user_can_modify_report",
        "website_validate_domain",
        "auth_register_user",
        "auth_register_company_and_user",
        "auth_lookup_session_with_company",
        "website_create",
        "website_update",
        "website_issue_api_key",
        "website_rotate_api_key",
        "website_revoke_api_key",
        "website_list_api_keys",
        "api_authenticate_website_key",
        "api_resolve_demo_website",
        "company_list_for_current_user",
        "company_list_members",
        "company_add_member",
        "company_update_member_role",
        "company_remove_member",
        "firewall_add_blocked_ip",
        "firewall_record_audit",
    }
    assert checked_names == expected_23
    assert len(checked_names) == 23

    ownership_clause = fn_block_match.group(2)
    assert "p.proname IN ('firewall_add_blocked_ip', 'firewall_record_audit') AND r.rolname = 'sec_data_owner'" in ownership_clause
    assert "p.proname NOT IN ('firewall_add_blocked_ip', 'firewall_record_audit') AND r.rolname = 'sec_auth_owner'" in ownership_clause


# ==========================================
# SQLite Schema, Constraints & Backfill Tests
# ==========================================


def test_sqlite_init_database_creates_multi_tenant_tables_and_columns(tmp_path: Path):
    """Fresh SQLite init must create all Phase 6 multi-tenant tables and tenant columns."""
    db_path = tmp_path / "mt_fresh.db"
    init_database(db_path)

    with get_db_connection(db_path) as conn:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row[0] for row in cur.fetchall()}

        expected = {
            "users",
            "sessions",
            "companies",
            "company_memberships",
            "websites",
            "website_api_keys",
            "analysis_reports",
            "raw_logs",
            "alerts",
            "blocked_ips",
            "firewall_audit_log",
        }
        assert expected.issubset(tables)

        for tbl, required_cols in (
            ("companies", {"id", "name", "slug", "status", "created_at"}),
            ("company_memberships", {"id", "company_id", "user_id", "role", "created_at"}),
            ("websites", {"id", "company_id", "name", "domain", "environment", "status", "created_at"}),
            ("website_api_keys", {"id", "company_id", "website_id", "key_prefix", "key_hash", "label", "is_active", "created_at", "last_used_at", "revoked_at"}),
            ("analysis_reports", {"id", "user_id", "company_id", "website_id", "report_title"}),
            ("blocked_ips", {"id", "company_id", "website_id", "ip_address", "status"}),
            ("firewall_audit_log", {"id", "company_id", "website_id", "ip_address", "action"}),
        ):
            cur.execute(f"PRAGMA table_info({tbl});")
            cols = {row[1] for row in cur.fetchall()}
            assert required_cols.issubset(cols), f"Missing columns on {tbl}: {required_cols - cols}"


def test_sqlite_company_membership_website_and_api_key_constraints(tmp_path: Path):
    """Verify SQLite constraints: unique memberships, company domain uniqueness, composite FKs, API keys."""
    db_path = tmp_path / "mt_constraints.db"
    init_database(db_path)

    pw_hash, salt = hash_password("StrongPass123!")
    now = 1_750_000_000

    with get_db_connection(db_path) as conn:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, email, password_hash, salt, role, created_at) VALUES ('u1', 'u1@acme.test', ?, ?, 'analyst', ?);",
            (pw_hash, salt, now),
        )
        u1 = cur.lastrowid

        cur.execute("INSERT INTO companies (name, slug, status, created_at) VALUES ('Acme Corp', 'acme-corp', 'active', ?);", (now,))
        c1 = cur.lastrowid
        cur.execute("INSERT INTO companies (name, slug, status, created_at) VALUES ('Beta Ltd', 'beta-ltd', 'active', ?);", (now,))
        c2 = cur.lastrowid

        # Valid membership
        cur.execute("INSERT INTO company_memberships (company_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?);", (c1, u1, now))

        # Invalid role rejected
        with pytest.raises(sqlite3.IntegrityError):
            cur.execute("INSERT INTO company_memberships (company_id, user_id, role, created_at) VALUES (?, ?, 'superadmin', ?);", (c2, u1, now))

        # Duplicate membership rejected
        with pytest.raises(sqlite3.IntegrityError):
            cur.execute("INSERT INTO company_memberships (company_id, user_id, role, created_at) VALUES (?, ?, 'admin', ?);", (c1, u1, now))

        # Same domain allowed in two separate companies, rejected twice in same company
        cur.execute("INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Acme App', 'login.example.com', 'production', 'active', ?);", (c1, now))
        w1 = cur.lastrowid
        cur.execute("INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Beta Mirror', 'login.example.com', 'staging', 'active', ?);", (c2, now))
        with pytest.raises(sqlite3.IntegrityError):
            cur.execute("INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Duplicate', 'LOGIN.example.com', 'production', 'active', ?);", (c1, now))

        # Valid API key succeeds
        fake_hash = "a" * 64
        cur.execute(
            "INSERT INTO website_api_keys (company_id, website_id, key_prefix, key_hash, label, is_active, created_at) VALUES (?, ?, 'slk_test', ?, 'Prod', 1, ?);",
            (c1, w1, fake_hash, now),
        )

        # Duplicate key_hash rejected
        with pytest.raises(sqlite3.IntegrityError):
            cur.execute(
                "INSERT INTO website_api_keys (company_id, website_id, key_prefix, key_hash, label, is_active, created_at) VALUES (?, ?, 'slk_dup', ?, 'Dup', 1, ?);",
                (c1, w1, fake_hash, now),
            )

        # Cross-tenant mismatch (website w1 belongs to c1, but inserting company c2) rejected by composite FK
        with pytest.raises(sqlite3.IntegrityError):
            cur.execute(
                "INSERT INTO website_api_keys (company_id, website_id, key_prefix, key_hash, label, is_active, created_at) VALUES (?, ?, 'slk_bad', ?, 'CrossTenant', 1, ?);",
                (c2, w1, "b" * 64, now),
            )


def test_sqlite_website_specific_ip_uniqueness_and_isolation(tmp_path: Path):
    """Blocking 203.0.113.10 on Website A must not overwrite or conflict with Website B."""
    db_path = tmp_path / "mt_ip_scope.db"
    init_database(db_path)

    now = 1_750_000_000
    with get_db_connection(db_path) as conn:
        cur = conn.cursor()
        cur.execute("INSERT INTO companies (name, slug, status, created_at) VALUES ('Company A', 'company-a', 'active', ?);", (now,))
        comp_a = int(cur.lastrowid)
        cur.execute("INSERT INTO companies (name, slug, status, created_at) VALUES ('Company B', 'company-b', 'active', ?);", (now,))
        comp_b = int(cur.lastrowid)

        cur.execute("INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Site A', 'a.example.com', 'production', 'active', ?);", (comp_a, now))
        site_a = int(cur.lastrowid)
        cur.execute("INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Site B', 'b.example.com', 'production', 'active', ?);", (comp_b, now))
        site_b = int(cur.lastrowid)
        cur.execute("INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Site C', 'c.example.com', 'production', 'active', ?);", (comp_b, now))
        site_c = int(cur.lastrowid)

    block_a = add_blocked_ip(
        ip_address="203.0.113.10",
        reason="Site A brute-force",
        company_id=comp_a,
        website_id=site_a,
        db_path=db_path,
    )
    block_b = add_blocked_ip(
        ip_address="203.0.113.10",
        reason="Site B brute-force",
        company_id=comp_b,
        website_id=site_b,
        db_path=db_path,
    )
    assert block_a != block_b

    # Same IP on same website refreshes in place instead of creating a duplicate row
    add_blocked_ip(
        ip_address="203.0.113.10",
        reason="Site A updated block",
        company_id=comp_a,
        website_id=site_a,
        db_path=db_path,
    )

    is_a, det_a = is_ip_blacklisted("203.0.113.10", company_id=comp_a, website_id=site_a, db_path=db_path)
    is_b, det_b = is_ip_blacklisted("203.0.113.10", company_id=comp_b, website_id=site_b, db_path=db_path)
    is_c, det_c = is_ip_blacklisted("203.0.113.10", company_id=comp_b, website_id=site_c, db_path=db_path)

    assert is_a and det_a["reason"] == "Site A updated block"
    assert is_b and det_b["reason"] == "Site B brute-force"
    assert not is_c and det_c is None

    assert len(get_blocked_ips(website_id=site_a, db_path=db_path)) == 1
    assert len(get_blocked_ips(website_id=site_b, db_path=db_path)) == 1
    assert len(get_firewall_audit_logs(company_id=comp_a, db_path=db_path)) == 2
    assert len(get_firewall_audit_logs(company_id=comp_b, db_path=db_path)) == 1


def test_sqlite_legacy_backfill_preserves_data_and_is_idempotent(tmp_path: Path):
    """Upgrading a legacy single-tenant SQLite DB must backfill without data loss or duplication."""
    db_path = tmp_path / "mt_legacy.db"
    now = 1_740_000_000
    pw_hash, salt = hash_password("LegacyPass99!")

    # Build exact legacy Phase 1-5 SQLite schema manually
    with sqlite3.connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_hash TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE analysis_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                report_title TEXT NOT NULL,
                source_type TEXT NOT NULL,
                total_events INTEGER NOT NULL,
                failed_events INTEGER NOT NULL,
                alert_count INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE raw_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                FOREIGN KEY (report_id) REFERENCES analysis_reports(id) ON DELETE CASCADE
            );
            CREATE TABLE alerts (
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
            CREATE TABLE blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                blocked_by_user TEXT NOT NULL,
                blocked_at INTEGER NOT NULL,
                duration_minutes INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                firewall_rule_id TEXT
            );
            CREATE TABLE firewall_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                command_executed TEXT NOT NULL,
                system_response TEXT,
                executed_at INTEGER NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO users (id, username, email, password_hash, salt, role, created_at) VALUES (1, 'alice', 'alice@example.com', ?, ?, 'analyst', ?);",
            (pw_hash, salt, now),
        )
        conn.execute(
            "INSERT INTO users (id, username, email, password_hash, salt, role, created_at) VALUES (2, 'bob', 'bob@example.com', ?, ?, 'analyst', ?);",
            (pw_hash, salt, now + 1),
        )
        conn.execute(
            "INSERT INTO analysis_reports (id, user_id, report_title, source_type, total_events, failed_events, alert_count, created_at) VALUES (1, 1, 'Live Demo Authentication Stream', 'Live Ingestion', 5, 5, 1, ?);",
            (now,),
        )
        conn.execute(
            "INSERT INTO analysis_reports (id, user_id, report_title, source_type, total_events, failed_events, alert_count, created_at) VALUES (2, 2, 'Bob Private Audit', 'CSV Upload', 12, 3, 1, ?);",
            (now,),
        )
        conn.execute(
            "INSERT INTO raw_logs (report_id, timestamp, source_ip, username, event_type, status) VALUES (1, '2026-01-01 00:00:01', '203.0.113.10', 'admin', 'LOGIN', 'FAILURE');"
        )
        conn.execute(
            "INSERT INTO alerts (report_id, alert_code, rule_name, severity, source_ip, target_username, failure_count, start_time, end_time, duration, explanation) VALUES (1, 'ALT-001', 'Brute Force', 'High', '203.0.113.10', 'admin', 5, '00:00:01', '00:00:05', '4s', '5 failures');"
        )
        conn.execute(
            "INSERT INTO blocked_ips (ip_address, reason, severity, blocked_by_user, blocked_at, duration_minutes, expires_at, status, firewall_rule_id) VALUES ('203.0.113.10', 'Legacy brute force', 'High', 'Auto', ?, 60, ?, 'ACTIVE', 'RULE-LEGACY-1');",
            (now, now + 3600),
        )
        conn.execute(
            "INSERT INTO firewall_audit_log (ip_address, action, status, command_executed, system_response, executed_at) VALUES ('203.0.113.10', 'APP_BLOCK', 'SUCCESS', 'BLOCK 203.0.113.10', 'OK', ?);",
            (now,),
        )

    # Run Phase 6A SQLite initialization/migration twice to test idempotency
    init_database(db_path)
    init_database(db_path)

    with get_db_connection(db_path) as conn:
        cur = conn.cursor()

        # Users mapped to separate default companies
        cur.execute("SELECT COUNT(*) FROM companies;")
        assert cur.fetchone()[0] == 2
        cur.execute("SELECT user_id, company_id, role FROM company_memberships ORDER BY user_id ASC;")
        memberships = [dict(r) for r in cur.fetchall()]
        assert len(memberships) == 2
        assert memberships[0]["company_id"] != memberships[1]["company_id"]
        assert memberships[0]["role"] == "owner" and memberships[1]["role"] == "owner"

        # Demo website seeded once under Alice's company (owner of Live Demo Authentication Stream)
        cur.execute("SELECT id, company_id, name, environment FROM websites;")
        websites = [dict(r) for r in cur.fetchall()]
        assert len(websites) == 1
        assert websites[0]["company_id"] == memberships[0]["company_id"]
        assert websites[0]["name"] == "Acme Demo Customer Portal"
        assert websites[0]["environment"] == "demo"
        demo_site_id = websites[0]["id"]

        # Both reports preserved and scoped to respective owners
        cur.execute("SELECT id, user_id, company_id, website_id, report_title FROM analysis_reports ORDER BY id ASC;")
        reports = [dict(r) for r in cur.fetchall()]
        assert len(reports) == 2
        assert reports[0]["company_id"] == memberships[0]["company_id"]
        assert reports[0]["website_id"] == demo_site_id
        assert reports[1]["company_id"] == memberships[1]["company_id"]
        assert reports[1]["website_id"] is None

        # Existing child logs & alerts preserved intact
        cur.execute("SELECT COUNT(*) FROM raw_logs;")
        assert cur.fetchone()[0] == 1
        cur.execute("SELECT COUNT(*) FROM alerts;")
        assert cur.fetchone()[0] == 1

        # Legacy blocked IP & audit preserved and backfilled cleanly
        cur.execute("SELECT ip_address, company_id, website_id FROM blocked_ips;")
        blk_rows = [dict(r) for r in cur.fetchall()]
        assert len(blk_rows) == 1
        assert blk_rows[0]["ip_address"] == "203.0.113.10"
        assert blk_rows[0]["company_id"] == memberships[0]["company_id"]
        assert blk_rows[0]["website_id"] == demo_site_id

        cur.execute("SELECT ip_address, company_id, website_id FROM firewall_audit_log;")
        audit_rows = [dict(r) for r in cur.fetchall()]
        assert len(audit_rows) == 1
        assert audit_rows[0]["company_id"] == memberships[0]["company_id"]
        assert audit_rows[0]["website_id"] == demo_site_id

        # Second tenant can now block the exact same IP after legacy upgrade
        cur.execute(
            "INSERT INTO websites (company_id, name, domain, environment, status, created_at) VALUES (?, 'Bob Portal', 'bob.example.com', 'production', 'active', ?);",
            (memberships[1]["company_id"], now),
        )
        bob_site_id = int(cur.lastrowid)

    add_blocked_ip(
        ip_address="203.0.113.10",
        reason="Bob site block",
        company_id=memberships[1]["company_id"],
        website_id=bob_site_id,
        db_path=db_path,
    )
    assert len(get_blocked_ips(db_path=db_path)) == 2


def test_sqlite_legacy_function_callers_remain_backwards_compatible(tmp_path: Path):
    """Existing single-tenant callers without company_id/website_id must work seamlessly in SQLite."""
    db_path = tmp_path / "mt_compat.db"
    init_database(db_path)

    pw_hash, salt = hash_password("CompatPass123!")
    uid = create_user("compat_user", "compat@example.com", pw_hash, salt, db_path=db_path)
    report_id = save_analysis_report(
        user_id=uid,
        report_title="Compat CSV Report",
        source_type="CSV Upload",
        total_events=1,
        failed_events=1,
        alert_count=0,
        logs_df=pd.DataFrame(
            [{"timestamp": "2026-01-01 00:00:00", "source_ip": "198.51.100.5", "username": "root", "event_type": "LOGIN", "status": "FAILURE"}]
        ),
        alerts_df=pd.DataFrame(),
        db_path=db_path,
    )
    assert report_id > 0

    log_id = record_auth_event("2026-01-01 00:00:05", "198.51.100.5", "admin", "LOGIN", "FAILURE", user_id=uid, db_path=db_path)
    assert log_id > 0

    blk_id = add_blocked_ip("198.51.100.5", "Compat brute-force", requesting_user_id=uid, db_path=db_path)
    assert blk_id > 0

    aud_id = record_firewall_audit("198.51.100.5", action="APP_BLOCK", requesting_user_id=uid, db_path=db_path)
    assert aud_id > 0

    is_blk, details = is_ip_blacklisted("198.51.100.5", requesting_user_id=uid, db_path=db_path)
    assert is_blk and details is not None


def _extract_pg_membership_check_query(sql: str) -> str:
    """Extract the post-migration pg_auth_members assertion query from the SQL script."""
    membership_check = re.search(
        r"IF\s+EXISTS\s*\(\s*(SELECT\s+1\s+FROM\s+pg_catalog\.pg_auth_members\s+am\b.*?)\)\s*THEN\s*"
        r"RAISE\s+EXCEPTION\s+'Security check failed: postgres still holds temporary owner role membership';",
        sql,
        flags=re.IGNORECASE | re.DOTALL,
    )
    assert membership_check is not None, "Final pg_auth_members check block missing"
    return membership_check.group(1)


def test_pg_migration_preserves_supabase_admin_memberships_and_revokes_only_current_user():
    """Migration must grant/revoke only CURRENT_USER temporary memberships and preserve supabase_admin rows."""
    sql = _read_phase6_sql()

    assert (
        "GRANT sec_auth_owner, sec_data_owner TO postgres "
        "WITH INHERIT TRUE, SET TRUE GRANTED BY CURRENT_USER;"
    ) in sql
    assert "REVOKE sec_auth_owner, sec_data_owner FROM postgres GRANTED BY CURRENT_USER;" in sql

    # Never revoke or alter pre-existing supabase_admin grants
    assert not re.search(r"REVOKE\b[^;]*GRANTED\s+BY\s+supabase_admin\b", sql, flags=re.IGNORECASE)
    assert not re.search(r"(?:REVOKE|DROP|ALTER)\s+.*\bsupabase_admin\b", sql, flags=re.IGNORECASE)

    # Final assertion must join role_grantor and allow supabase_admin while rejecting non-supabase_admin
    check_query = _extract_pg_membership_check_query(sql)
    assert "JOIN pg_catalog.pg_roles role_grantor ON role_grantor.oid = am.grantor" in check_query
    assert "role_grantor.rolname != 'supabase_admin'" in check_query


def test_pg_migration_membership_assertion_query_allows_supabase_admin_and_rejects_temporary_grants():
    """Simulate pg_catalog.pg_auth_members rows to verify the exact Check 8 SQL predicate."""
    check_query = _extract_pg_membership_check_query(_read_phase6_sql())

    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("ATTACH DATABASE ':memory:' AS pg_catalog;")
        conn.execute(
            "CREATE TABLE pg_catalog.pg_roles (oid INTEGER PRIMARY KEY, rolname TEXT NOT NULL UNIQUE);"
        )
        conn.execute(
            """
            CREATE TABLE pg_catalog.pg_auth_members (
                oid INTEGER PRIMARY KEY AUTOINCREMENT,
                roleid INTEGER NOT NULL,
                member INTEGER NOT NULL,
                grantor INTEGER NOT NULL,
                admin_option INTEGER NOT NULL DEFAULT 0,
                inherit_option INTEGER NOT NULL DEFAULT 1,
                set_option INTEGER NOT NULL DEFAULT 1,
                UNIQUE (roleid, member, grantor)
            );
            """
        )
        roles = {
            "supabase_admin": 10,
            "postgres": 20,
            "sec_auth_owner": 30,
            "sec_data_owner": 40,
        }
        conn.executemany(
            "INSERT INTO pg_catalog.pg_roles (oid, rolname) VALUES (?, ?);",
            [(oid, name) for name, oid in roles.items()],
        )

        # Pre-existing Supabase administrative grants from supabase_admin (admin_option = true)
        conn.executemany(
            """
            INSERT INTO pg_catalog.pg_auth_members
                (roleid, member, grantor, admin_option, inherit_option, set_option)
            VALUES (?, ?, ?, 1, 0, 0);
            """,
            [
                (roles["sec_auth_owner"], roles["postgres"], roles["supabase_admin"]),
                (roles["sec_data_owner"], roles["postgres"], roles["supabase_admin"]),
            ],
        )

        # Case 1: Only pre-existing supabase_admin grants exist -> assertion must PASS (0 matches)
        assert conn.execute(check_query).fetchall() == []

        # Case 2: Simulate Section 2 GRANT ... WITH INHERIT TRUE, SET TRUE GRANTED BY CURRENT_USER (postgres)
        conn.executemany(
            """
            INSERT INTO pg_catalog.pg_auth_members
                (roleid, member, grantor, admin_option, inherit_option, set_option)
            VALUES (?, ?, ?, 0, 1, 1);
            """,
            [
                (roles["sec_auth_owner"], roles["postgres"], roles["postgres"]),
                (roles["sec_data_owner"], roles["postgres"], roles["postgres"]),
            ],
        )
        # While temporary grants remain unrevoked -> assertion MUST FAIL (matches temporary rows)
        assert len(conn.execute(check_query).fetchall()) == 2

        # Case 3: Simulate Section 8 REVOKE ... FROM postgres GRANTED BY CURRENT_USER
        conn.execute(
            """
            DELETE FROM pg_catalog.pg_auth_members
            WHERE member = ?
              AND roleid IN (?, ?)
              AND grantor = ?;
            """,
            (roles["postgres"], roles["sec_auth_owner"], roles["sec_data_owner"], roles["postgres"]),
        )
        # Assertion must PASS again, and both pre-existing supabase_admin rows remain untouched
        assert conn.execute(check_query).fetchall() == []
        remaining = conn.execute(
            "SELECT roleid, member, grantor, admin_option FROM pg_catalog.pg_auth_members ORDER BY roleid;"
        ).fetchall()
        assert remaining == [
            (roles["sec_auth_owner"], roles["postgres"], roles["supabase_admin"], 1),
            (roles["sec_data_owner"], roles["postgres"], roles["supabase_admin"], 1),
        ]
    finally:
        conn.close()
