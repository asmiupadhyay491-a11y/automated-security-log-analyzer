-- =========================================================================
-- setup_supabase_schema.sql
-- Hardened Security Schema for Automated Security Log Analyzer
-- 
-- Execution Instructions:
-- Run this script ONCE as an administrator (postgres) in the Supabase SQL Editor.
-- Replace 'YOUR_STRONG_APPLICATION_PASSWORD' with a secure random secret.
-- 
-- Transactional Safety:
-- The entire script is wrapped in a BEGIN ... COMMIT block. If any statement
-- fails, the entire transaction rolls back cleanly, preventing partial schema states.
-- =========================================================================

BEGIN;

-- =========================================================================
-- PREFLIGHT CHECK
-- Verify schema environment and ensure no unexpected collisions occur
-- =========================================================================
DO $$
DECLARE
    v_existing_tables INT;
BEGIN
    SELECT COUNT(*) INTO v_existing_tables
    FROM pg_catalog.pg_tables
    WHERE schemaname = 'public'
      AND tablename NOT IN ('users', 'sessions', 'analysis_reports', 'raw_logs', 'alerts', 'blocked_ips', 'firewall_audit_log');

    IF v_existing_tables > 0 THEN
        RAISE NOTICE 'Preflight check: Found % non-application tables in public schema. They will remain untouched.', v_existing_tables;
    END IF;
END $$;

-- =========================================================================
-- 1. ROLE DEFINITIONS
-- =========================================================================
DO $$
BEGIN
    -- Dedicated NOLOGIN role for authentication & identity functions
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'sec_auth_owner') THEN
        CREATE ROLE sec_auth_owner WITH NOLOGIN;
    END IF;

    -- Dedicated NOLOGIN role for security analysis & telemetry data
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'sec_data_owner') THEN
        CREATE ROLE sec_data_owner WITH NOLOGIN;
    END IF;

    -- Runtime application role (used by Flask & Streamlit over connection pooler)
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'sec_app_user') THEN
        CREATE ROLE sec_app_user WITH LOGIN PASSWORD 'YOUR_STRONG_APPLICATION_PASSWORD' NOINHERIT;
    END IF;
END $$;

-- Temporarily grant membership to postgres for ownership assignment
GRANT sec_auth_owner TO postgres WITH INHERIT TRUE, SET TRUE;
GRANT sec_data_owner TO postgres WITH INHERIT TRUE, SET TRUE;

-- Temporary CREATE privilege for schema setup, strictly revoked at the end of this transaction
GRANT USAGE, CREATE ON SCHEMA public TO sec_auth_owner, sec_data_owner;
GRANT USAGE ON SCHEMA public TO sec_app_user;

-- =========================================================================
-- 2. TABLE DEFINITIONS & SEPARATE DUAL-OWNER ASSIGNMENT
-- =========================================================================

-- --- AUTH TABLES (Owned by sec_auth_owner) ---
CREATE TABLE IF NOT EXISTS public.users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt VARCHAR(64) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'analyst',
    created_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON public.users (LOWER(username));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON public.users (LOWER(email));
ALTER TABLE public.users OWNER TO sec_auth_owner;
ALTER SEQUENCE public.users_id_seq OWNER TO sec_auth_owner;

CREATE TABLE IF NOT EXISTS public.sessions (
    id BIGSERIAL PRIMARY KEY,
    session_hash VARCHAR(64) UNIQUE NOT NULL,
    user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_sessions_hash ON public.sessions(session_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON public.sessions(expires_at);
ALTER TABLE public.sessions OWNER TO sec_auth_owner;
ALTER SEQUENCE public.sessions_id_seq OWNER TO sec_auth_owner;

-- --- DATA TABLES (Owned by sec_data_owner) ---
CREATE TABLE IF NOT EXISTS public.analysis_reports (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    report_title VARCHAR(255) NOT NULL,
    source_type VARCHAR(100) NOT NULL,
    total_events INT NOT NULL,
    failed_events INT NOT NULL,
    alert_count INT NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_user ON public.analysis_reports(user_id);
ALTER TABLE public.analysis_reports OWNER TO sec_data_owner;
ALTER SEQUENCE public.analysis_reports_id_seq OWNER TO sec_data_owner;

CREATE TABLE IF NOT EXISTS public.raw_logs (
    id BIGSERIAL PRIMARY KEY,
    report_id BIGINT NOT NULL REFERENCES public.analysis_reports(id) ON DELETE CASCADE,
    timestamp VARCHAR(50) NOT NULL,
    source_ip VARCHAR(50) NOT NULL,
    username VARCHAR(100) NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    status VARCHAR(50) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_report ON public.raw_logs(report_id);
ALTER TABLE public.raw_logs OWNER TO sec_data_owner;
ALTER SEQUENCE public.raw_logs_id_seq OWNER TO sec_data_owner;

CREATE TABLE IF NOT EXISTS public.alerts (
    id BIGSERIAL PRIMARY KEY,
    report_id BIGINT NOT NULL REFERENCES public.analysis_reports(id) ON DELETE CASCADE,
    alert_code VARCHAR(50) NOT NULL,
    rule_name VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    source_ip VARCHAR(100) NOT NULL,
    target_username VARCHAR(100) NOT NULL,
    failure_count INT NOT NULL,
    start_time VARCHAR(50) NOT NULL,
    end_time VARCHAR(50) NOT NULL,
    duration VARCHAR(50) NOT NULL,
    explanation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_report ON public.alerts(report_id);
ALTER TABLE public.alerts OWNER TO sec_data_owner;
ALTER SEQUENCE public.alerts_id_seq OWNER TO sec_data_owner;

CREATE TABLE IF NOT EXISTS public.blocked_ips (
    id BIGSERIAL PRIMARY KEY,
    ip_address VARCHAR(50) UNIQUE NOT NULL,
    reason TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    blocked_by_user VARCHAR(100) NOT NULL,
    blocked_at BIGINT NOT NULL,
    duration_minutes INT NOT NULL,
    expires_at BIGINT NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    firewall_rule_id VARCHAR(100)
);
ALTER TABLE public.blocked_ips OWNER TO sec_data_owner;
ALTER SEQUENCE public.blocked_ips_id_seq OWNER TO sec_data_owner;

CREATE TABLE IF NOT EXISTS public.firewall_audit_log (
    id BIGSERIAL PRIMARY KEY,
    ip_address VARCHAR(50) NOT NULL,
    action VARCHAR(50) NOT NULL,
    status VARCHAR(50) NOT NULL,
    command_executed TEXT NOT NULL,
    system_response TEXT,
    executed_at BIGINT NOT NULL
);
ALTER TABLE public.firewall_audit_log OWNER TO sec_data_owner;
ALTER SEQUENCE public.firewall_audit_log_id_seq OWNER TO sec_data_owner;

-- =========================================================================
-- 3. FUNCTIONS (OWNED BY sec_auth_owner, search_path = '')
-- All function logic fully qualifies every schema, table, function and type.
-- Uses standard catalog functions: btrim(), date_part(), lower(), now().
-- =========================================================================

-- Safe context reader: SECURITY INVOKER (reads transaction-local setting)
CREATE OR REPLACE FUNCTION public.current_app_user_id() 
RETURNS pg_catalog.int8 AS $$
DECLARE
    v_setting pg_catalog.text;
BEGIN
    v_setting := pg_catalog.current_setting('app.current_user_id', true);
    IF v_setting IS NULL OR v_setting = '' THEN
        RETURN NULL;
    END IF;
    RETURN v_setting::pg_catalog.int8;
END;
$$ LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '';
ALTER FUNCTION public.current_app_user_id() OWNER TO sec_auth_owner;

-- 1. User authentication lookup (Matches username OR email, returns credentials)
CREATE OR REPLACE FUNCTION public.auth_lookup_user(p_identifier pg_catalog.varchar)
RETURNS TABLE (
    id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    password_hash pg_catalog.text,
    salt pg_catalog.varchar(64),
    role pg_catalog.varchar(50)
) AS $$
DECLARE
    v_clean pg_catalog.text;
BEGIN
    v_clean := pg_catalog.lower(pg_catalog.btrim(p_identifier::pg_catalog.text));
    RETURN QUERY
    SELECT u.id, u.username, u.email, u.password_hash, u.salt, u.role
    FROM public.users u
    WHERE pg_catalog.lower(u.username::pg_catalog.text) = v_clean
       OR pg_catalog.lower(u.email::pg_catalog.text) = v_clean
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_lookup_user(pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 2. Safe profile lookup (OMITS password_hash and salt)
CREATE OR REPLACE FUNCTION public.auth_get_current_user_profile()
RETURNS TABLE (
    id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    role pg_catalog.varchar(50),
    created_at pg_catalog.int8
) AS $$
DECLARE
    v_user_id pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Unauthenticated request' USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN QUERY
    SELECT u.id, u.username, u.email, u.role, u.created_at
    FROM public.users u
    WHERE u.id = v_user_id;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_get_current_user_profile() OWNER TO sec_auth_owner;

-- 3. Safe registration function (Role locked to 'analyst')
-- Hardened with cross-collision prevention and transaction advisory locks against race conditions
CREATE OR REPLACE FUNCTION public.auth_register_user(
    p_username pg_catalog.varchar(100),
    p_email pg_catalog.varchar(255),
    p_password_hash pg_catalog.text,
    p_salt pg_catalog.varchar(64),
    p_created_at pg_catalog.int8
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_clean_user pg_catalog.text;
    v_clean_email pg_catalog.text;
BEGIN
    v_clean_user := pg_catalog.lower(pg_catalog.btrim(p_username::pg_catalog.text));
    v_clean_email := pg_catalog.lower(pg_catalog.btrim(p_email::pg_catalog.text));

    -- Prevent identical username and email within the same request
    IF v_clean_user = v_clean_email THEN
        RAISE EXCEPTION 'Username and email cannot be identical' USING ERRCODE = 'check_violation';
    END IF;

    -- Concurrency & Deadlock Protection:
    -- Compute 32-bit hashes and acquire transaction-level advisory locks in strictly ascending order.
    -- Strict lock ordering guarantees that concurrent cross-colliding requests cannot deadlock.
    DECLARE
        v_h1 pg_catalog.int4;
        v_h2 pg_catalog.int4;
    BEGIN
        v_h1 := pg_catalog.hashtext(v_clean_user);
        v_h2 := pg_catalog.hashtext(v_clean_email);

        IF v_h1 < v_h2 THEN
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h1);
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h2);
        ELSIF v_h2 < v_h1 THEN
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h2);
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h1);
        ELSE
            -- In the rare event of a 32-bit hash collision on distinct strings, lock single hash
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h1);
        END IF;
    END;

    -- Cross-check 1: Requested username must not match any existing username OR email
    IF EXISTS (
        SELECT 1 FROM public.users
        WHERE pg_catalog.lower(username::pg_catalog.text) = v_clean_user
           OR pg_catalog.lower(email::pg_catalog.text) = v_clean_user
    ) THEN
        RAISE EXCEPTION 'Username already taken or matches an existing email' USING ERRCODE = 'unique_violation';
    END IF;

    -- Cross-check 2: Requested email must not match any existing email OR username
    IF EXISTS (
        SELECT 1 FROM public.users
        WHERE pg_catalog.lower(email::pg_catalog.text) = v_clean_email
           OR pg_catalog.lower(username::pg_catalog.text) = v_clean_email
    ) THEN
        RAISE EXCEPTION 'Email already registered or matches an existing username' USING ERRCODE = 'unique_violation';
    END IF;

    INSERT INTO public.users (username, email, password_hash, salt, role, created_at)
    VALUES (v_clean_user, v_clean_email, p_password_hash, p_salt, 'analyst', p_created_at)
    RETURNING id INTO v_user_id;

    RETURN v_user_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_register_user(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 4. Session creation function (DERIVES user_id strictly from trusted context)
CREATE OR REPLACE FUNCTION public.auth_create_session(
    p_session_hash pg_catalog.varchar(64),
    p_expires_at pg_catalog.int8
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_session_id pg_catalog.int8;
    v_now_epoch pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Cannot create session without authenticated context' USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_now_epoch := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;

    INSERT INTO public.sessions (session_hash, user_id, created_at, expires_at, revoked)
    VALUES (p_session_hash, v_user_id, v_now_epoch, p_expires_at, FALSE)
    RETURNING id INTO v_session_id;

    RETURN v_session_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_create_session(pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 5. Session lookup & validation
CREATE OR REPLACE FUNCTION public.auth_lookup_session(p_session_hash pg_catalog.varchar(64))
RETURNS TABLE (
    user_id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    role pg_catalog.varchar(50),
    expires_at pg_catalog.int8
) AS $$
DECLARE
    v_now_epoch pg_catalog.int8;
BEGIN
    v_now_epoch := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;

    RETURN QUERY
    SELECT u.id, u.username, u.email, u.role, s.expires_at
    FROM public.sessions s
    JOIN public.users u ON s.user_id = u.id
    WHERE s.session_hash = p_session_hash
      AND s.revoked = FALSE
      AND s.expires_at > v_now_epoch
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_lookup_session(pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 6. Session revocation (Logout single session - enforces ownership check)
CREATE OR REPLACE FUNCTION public.auth_revoke_session(p_session_hash pg_catalog.varchar(64))
RETURNS pg_catalog.bool AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_rows pg_catalog.int4;
BEGIN
    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Cannot revoke session without authenticated context' USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Enforce that a user can ONLY revoke a session belonging to their own user_id
    DELETE FROM public.sessions 
    WHERE session_hash = p_session_hash 
      AND user_id = v_user_id;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows > 0;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_revoke_session(pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 7. Revoke all sessions belonging to the CURRENT user
CREATE OR REPLACE FUNCTION public.auth_revoke_all_user_sessions()
RETURNS pg_catalog.int4 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_rows pg_catalog.int4;
BEGIN
    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Cannot revoke sessions without authenticated context' USING ERRCODE = 'insufficient_privilege';
    END IF;

    DELETE FROM public.sessions WHERE user_id = v_user_id;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_revoke_all_user_sessions() OWNER TO sec_auth_owner;

-- =========================================================================
-- 4. EXPLICIT OBJECT PERMISSIONS & DEFAULT PRIVILEGE HARDENING
-- =========================================================================

-- Explicitly revoke permissions on the 7 application tables from untrusted roles
REVOKE ALL ON public.users, public.sessions, public.analysis_reports, public.raw_logs, public.alerts, public.blocked_ips, public.firewall_audit_log FROM PUBLIC, anon, authenticated, service_role;

-- Explicitly revoke permissions on the 7 application sequences
REVOKE ALL ON SEQUENCE public.users_id_seq, public.sessions_id_seq, public.analysis_reports_id_seq, public.raw_logs_id_seq, public.alerts_id_seq, public.blocked_ips_id_seq, public.firewall_audit_log_id_seq FROM PUBLIC, anon, authenticated, service_role;

-- Explicitly revoke permissions on all 8 application functions
REVOKE ALL ON FUNCTION public.current_app_user_id() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_lookup_user(pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_get_current_user_profile() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_register_user(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_create_session(pg_catalog.varchar, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_lookup_session(pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_revoke_session(pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_revoke_all_user_sessions() FROM PUBLIC, anon, authenticated, service_role;

-- Direct table access from sec_app_user to users and sessions is completely REVOKED
REVOKE ALL ON public.users FROM sec_app_user;
REVOKE ALL ON public.sessions FROM sec_app_user;

-- Data tables: Explicit DML for sec_app_user (Controlled strictly by RLS)
GRANT SELECT, INSERT, UPDATE, DELETE ON public.analysis_reports TO sec_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.raw_logs TO sec_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.alerts TO sec_app_user;

-- Sequences for data tables
GRANT USAGE, SELECT ON SEQUENCE public.analysis_reports_id_seq TO sec_app_user;
GRANT USAGE, SELECT ON SEQUENCE public.raw_logs_id_seq TO sec_app_user;
GRANT USAGE, SELECT ON SEQUENCE public.alerts_id_seq TO sec_app_user;

-- System-wide firewall tables: READ-ONLY for sec_app_user
GRANT SELECT ON public.blocked_ips TO sec_app_user;
GRANT SELECT ON public.firewall_audit_log TO sec_app_user;

-- Auth functions: Explicit EXECUTE permissions for sec_app_user
GRANT EXECUTE ON FUNCTION public.current_app_user_id() TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_lookup_user(pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_get_current_user_profile() TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_register_user(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_create_session(pg_catalog.varchar, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_lookup_session(pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_revoke_session(pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_revoke_all_user_sessions() TO sec_app_user;

-- Hardening Default Privileges for Future Objects:
-- Explicitly configure schema-specific defaults for postgres, sec_auth_owner, and sec_data_owner
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

ALTER DEFAULT PRIVILEGES FOR ROLE sec_auth_owner IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE sec_auth_owner IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE sec_auth_owner IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

ALTER DEFAULT PRIVILEGES FOR ROLE sec_data_owner IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE sec_data_owner IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE sec_data_owner IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

-- Global default privileges: Ensure future functions created by these roles are never globally public
ALTER DEFAULT PRIVILEGES FOR ROLE postgres REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE sec_auth_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE sec_data_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, anon, authenticated, service_role;

-- Revoke temporary CREATE privilege on public schema from all roles
REVOKE CREATE ON SCHEMA public FROM PUBLIC, anon, authenticated, service_role, sec_auth_owner, sec_data_owner, sec_app_user;

-- =========================================================================
-- 5. ROW LEVEL SECURITY (RLS) POLICIES
-- =========================================================================
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analysis_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.raw_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blocked_ips ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.firewall_audit_log ENABLE ROW LEVEL SECURITY;

-- Reports: Scoped strictly to current user context
CREATE POLICY reports_user_isolation ON public.analysis_reports
    FOR ALL USING (user_id = public.current_app_user_id());

-- Child tables: Cascaded isolation
CREATE POLICY alerts_user_isolation ON public.alerts
    FOR ALL USING (report_id IN (SELECT id FROM public.analysis_reports WHERE user_id = public.current_app_user_id()));

CREATE POLICY logs_user_isolation ON public.raw_logs
    FOR ALL USING (report_id IN (SELECT id FROM public.analysis_reports WHERE user_id = public.current_app_user_id()));

-- Firewall Monitoring: Read-only view for authenticated analysts
CREATE POLICY blocked_ips_view ON public.blocked_ips
    FOR SELECT USING (public.current_app_user_id() IS NOT NULL);

CREATE POLICY firewall_audit_view ON public.firewall_audit_log
    FOR SELECT USING (public.current_app_user_id() IS NOT NULL);

-- =========================================================================
-- Note on Temporary Role Memberships:
-- postgres retains membership in sec_auth_owner and sec_data_owner
-- during data migration (migrate_sqlite_to_supabase.py) so that administrative
-- record insertion and sequence synchronization succeed.
--
-- After migration and verification are complete, run:
-- scripts/cleanup_supabase_migration_access.sql
-- to revoke these memberships.
-- =========================================================================

COMMIT;
