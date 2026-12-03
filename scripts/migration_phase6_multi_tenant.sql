-- =========================================================================
-- migration_phase6_multi_tenant.sql
-- Automated Security Log Analyzer - Phase 6A Multi-Tenant Database Migration
--
-- Purpose:
-- Extends the existing dual-owner, least-privilege Supabase PostgreSQL
-- schema to safely support multiple companies (tenants), registered websites,
-- per-website API credentials, tenant-scoped brute-force detection / IP
-- blocking, and tenant-isolated Row Level Security (RLS) policies while
-- preserving all existing production users, reports, raw logs, blocked IPs,
-- and firewall audit history.
--
-- New Tables (Owned by sec_auth_owner):
-- 1. public.companies
-- 2. public.company_memberships
-- 3. public.websites
-- 4. public.website_api_keys
--
-- Altered Tables (Owned by sec_data_owner):
-- 1. public.analysis_reports   (+ company_id NOT NULL, optional website_id)
-- 2. public.blocked_ips        (+ company_id NOT NULL, website_id NOT NULL,
--                               UNIQUE(ip_address) -> UNIQUE(website_id, ip_address))
-- 3. public.firewall_audit_log (+ company_id NOT NULL, website_id NOT NULL)
--
-- Security Controls:
-- 1. Transactional run-once guard prevents accidental or repeated execution.
-- 2. Preserves dual-owner separation (sec_auth_owner vs sec_data_owner) and
--    runtime least-privilege role (sec_app_user).
-- 3. Composite FK (website_id, company_id) -> websites(id, company_id) makes
--    cross-tenant website/company mismatch impossible at database level.
-- 4. All SECURITY DEFINER functions lock search_path = '' and fully qualify
--    every pg_catalog / public object and type reference.
-- 5. Direct access to public.website_api_keys (containing key_hash) is
--    completely REVOKED from sec_app_user and untrusted roles.
-- 6. Temporary privilege elevations (CREATE on public, owner role grants)
--    are strictly revoked before COMMIT.
--
-- Execution Instructions:
-- Run this script ONCE manually as administrator (postgres) in the Supabase
-- SQL Editor after taking a database backup. Do NOT re-run.
-- =========================================================================

BEGIN;

-- =========================================================================
-- 1. RUN-ONCE SAFETY & PREREQUISITE GUARD
-- Aborts immediately if Phase 6 multi-tenant objects already exist or if the
-- prerequisite base schema/roles are missing.
-- =========================================================================
DO $$
DECLARE
    v_missing_roles pg_catalog.int4;
    v_col_count pg_catalog.int4;
BEGIN
    -- Verify prerequisite base tables exist
    IF pg_catalog.to_regclass('public.users') IS NULL
       OR pg_catalog.to_regclass('public.sessions') IS NULL
       OR pg_catalog.to_regclass('public.analysis_reports') IS NULL
       OR pg_catalog.to_regclass('public.raw_logs') IS NULL
       OR pg_catalog.to_regclass('public.alerts') IS NULL
       OR pg_catalog.to_regclass('public.blocked_ips') IS NULL
       OR pg_catalog.to_regclass('public.firewall_audit_log') IS NULL THEN
        RAISE EXCEPTION 'Prerequisite Phase 1-5 base tables missing. Run setup_supabase_schema.sql first.'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;

    -- Verify prerequisite dual-owner & runtime roles exist
    SELECT pg_catalog.count(*)::pg_catalog.int4
    INTO v_missing_roles
    FROM (VALUES ('sec_auth_owner'), ('sec_data_owner'), ('sec_app_user')) AS req(role_name)
    WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = req.role_name
    );

    IF v_missing_roles > 0 THEN
        RAISE EXCEPTION 'Prerequisite database roles (sec_auth_owner, sec_data_owner, sec_app_user) are missing.'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;

    -- Run-once guard: abort if any new table already exists
    IF pg_catalog.to_regclass('public.companies') IS NOT NULL
       OR pg_catalog.to_regclass('public.company_memberships') IS NOT NULL
       OR pg_catalog.to_regclass('public.websites') IS NOT NULL
       OR pg_catalog.to_regclass('public.website_api_keys') IS NOT NULL THEN
        RAISE EXCEPTION 'Phase 6 multi-tenant migration already applied (multi-tenant tables already exist). Aborting.'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;

    -- Run-once guard: abort if any target columns already exist
    SELECT pg_catalog.count(*)::pg_catalog.int4
    INTO v_col_count
    FROM information_schema.columns c
    WHERE c.table_schema = 'public'
      AND c.table_name IN ('analysis_reports', 'blocked_ips', 'firewall_audit_log')
      AND c.column_name IN ('company_id', 'website_id');

    IF v_col_count > 0 THEN
        RAISE EXCEPTION 'Phase 6 multi-tenant columns already exist on target data tables (% found). Aborting.', v_col_count
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END $$;

-- =========================================================================
-- 2. TEMPORARY PRIVILEGE ELEVATION FOR MIGRATION & OWNERSHIP ASSIGNMENT
-- Granted strictly inside this transaction (GRANTED BY CURRENT_USER) and
-- revoked before COMMIT without altering pre-existing supabase_admin grants.
-- =========================================================================
GRANT sec_auth_owner, sec_data_owner TO postgres WITH INHERIT TRUE, SET TRUE GRANTED BY CURRENT_USER;
GRANT USAGE, CREATE ON SCHEMA public TO postgres, sec_auth_owner, sec_data_owner;

-- =========================================================================
-- 3. NEW MULTI-TENANT IDENTITY & CREDENTIAL TABLES (OWNED BY sec_auth_owner)
-- =========================================================================

CREATE TABLE public.companies (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX idx_companies_slug_lower ON public.companies (LOWER(slug));
ALTER TABLE public.companies OWNER TO sec_auth_owner;
ALTER SEQUENCE public.companies_id_seq OWNER TO sec_auth_owner;

CREATE TABLE public.company_memberships (
    id BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES public.companies(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    role VARCHAR(50) NOT NULL DEFAULT 'analyst' CHECK (role IN ('owner', 'admin', 'analyst')),
    created_at BIGINT NOT NULL,
    UNIQUE (company_id, user_id)
);
CREATE INDEX idx_memberships_user ON public.company_memberships(user_id);
CREATE INDEX idx_memberships_company ON public.company_memberships(company_id);
ALTER TABLE public.company_memberships OWNER TO sec_auth_owner;
ALTER SEQUENCE public.company_memberships_id_seq OWNER TO sec_auth_owner;

CREATE TABLE public.websites (
    id BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES public.companies(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    domain VARCHAR(255) NOT NULL,
    environment VARCHAR(30) NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'demo')),
    status VARCHAR(30) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at BIGINT NOT NULL,
    UNIQUE (id, company_id)
);
CREATE UNIQUE INDEX idx_websites_company_domain_lower ON public.websites (company_id, LOWER(domain));
CREATE INDEX idx_websites_company ON public.websites(company_id);
ALTER TABLE public.websites OWNER TO sec_auth_owner;
ALTER SEQUENCE public.websites_id_seq OWNER TO sec_auth_owner;

CREATE TABLE public.website_api_keys (
    id BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES public.companies(id) ON DELETE CASCADE,
    website_id BIGINT NOT NULL,
    key_prefix VARCHAR(24) NOT NULL,
    key_hash VARCHAR(64) UNIQUE NOT NULL,
    label VARCHAR(100) NOT NULL DEFAULT 'Default Key',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT,
    revoked_at BIGINT,
    CONSTRAINT fk_website_api_keys_website_company
        FOREIGN KEY (website_id, company_id) REFERENCES public.websites(id, company_id) ON DELETE CASCADE
);
CREATE INDEX idx_api_keys_hash ON public.website_api_keys(key_hash);
CREATE INDEX idx_api_keys_company ON public.website_api_keys(company_id);
CREATE INDEX idx_api_keys_website ON public.website_api_keys(website_id);
ALTER TABLE public.website_api_keys OWNER TO sec_auth_owner;
ALTER SEQUENCE public.website_api_keys_id_seq OWNER TO sec_auth_owner;

-- Allow sec_data_owner tables to enforce FK references to companies & websites
-- without granting SELECT/DML access to tenant metadata tables.
GRANT REFERENCES ON public.companies, public.websites TO sec_data_owner;

-- =========================================================================
-- 4. EXTEND EXISTING DATA TABLES FOR MULTI-TENANCY
-- Columns start NULLable so existing rows can be safely backfilled before
-- enforcing NOT NULL and website-scoped uniqueness.
-- =========================================================================

-- 4a. analysis_reports (website_id remains optional for offline CSV/SSH reports)
ALTER TABLE public.analysis_reports
    ADD COLUMN company_id BIGINT REFERENCES public.companies(id) ON DELETE CASCADE,
    ADD COLUMN website_id BIGINT;

ALTER TABLE public.analysis_reports
    ADD CONSTRAINT fk_reports_website_company
        FOREIGN KEY (website_id, company_id) REFERENCES public.websites(id, company_id) ON DELETE CASCADE;

-- 4b. blocked_ips (drop global IP uniqueness after columns exist; re-add per website after backfill)
ALTER TABLE public.blocked_ips
    ADD COLUMN company_id BIGINT REFERENCES public.companies(id) ON DELETE CASCADE,
    ADD COLUMN website_id BIGINT;

ALTER TABLE public.blocked_ips
    ADD CONSTRAINT fk_blocked_ips_website_company
        FOREIGN KEY (website_id, company_id) REFERENCES public.websites(id, company_id) ON DELETE CASCADE;

DO $$
DECLARE
    v_constraint_name pg_catalog.name;
BEGIN
    FOR v_constraint_name IN
        SELECT con.conname
        FROM pg_catalog.pg_constraint con
        JOIN pg_catalog.pg_attribute att
          ON att.attrelid = con.conrelid
         AND att.attnum = con.conkey[1]
        WHERE con.conrelid = 'public.blocked_ips'::pg_catalog.regclass
          AND con.contype = 'u'
          AND pg_catalog.array_length(con.conkey, 1) = 1
          AND att.attname = 'ip_address'
    LOOP
        EXECUTE pg_catalog.format('ALTER TABLE public.blocked_ips DROP CONSTRAINT %I', v_constraint_name);
    END LOOP;
END $$;

-- 4c. firewall_audit_log
ALTER TABLE public.firewall_audit_log
    ADD COLUMN company_id BIGINT REFERENCES public.companies(id) ON DELETE CASCADE,
    ADD COLUMN website_id BIGINT;

ALTER TABLE public.firewall_audit_log
    ADD CONSTRAINT fk_firewall_audit_website_company
        FOREIGN KEY (website_id, company_id) REFERENCES public.websites(id, company_id) ON DELETE CASCADE;

-- =========================================================================
-- 5. NON-DESTRUCTIVE BACKFILL OF EXISTING PRODUCTION RECORDS
-- - Each pre-existing user gets their own isolated default company & owner role.
-- - Each pre-existing report is attached to its author's default company.
-- - A Demo Portal website is seeded for the demo stream owner (or system default)
--   so existing Live Demo streams, blocked_ips, and firewall_audit_log entries
--   remain intact and scoped.
-- =========================================================================
DO $$
DECLARE
    r_user RECORD;
    v_company_id pg_catalog.int8;
    v_slug pg_catalog.text;
    v_company_name pg_catalog.text;
    v_now pg_catalog.int8;
    v_demo_company_id pg_catalog.int8;
    v_demo_website_id pg_catalog.int8;
    v_blocked_cnt pg_catalog.int8;
    v_audit_cnt pg_catalog.int8;
BEGIN
    v_now := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;

    -- 5a. Provision an isolated default company for every existing user
    FOR r_user IN
        SELECT u.id, u.username, u.created_at
        FROM public.users u
        ORDER BY u.id ASC
    LOOP
        v_company_name := pg_catalog.left('Organization - ' || r_user.username::pg_catalog.text, 150);
        v_slug := pg_catalog.regexp_replace(
            pg_catalog.lower(r_user.username::pg_catalog.text),
            '[^a-z0-9]+',
            '-',
            'g'
        );
        v_slug := pg_catalog.btrim(v_slug, '-');
        IF v_slug = '' THEN
            v_slug := 'user';
        END IF;
        v_slug := pg_catalog.left('org-' || r_user.id::pg_catalog.text || '-' || v_slug, 100);

        INSERT INTO public.companies (name, slug, status, created_at)
        VALUES (v_company_name, v_slug, 'active', r_user.created_at)
        RETURNING id INTO v_company_id;

        INSERT INTO public.company_memberships (company_id, user_id, role, created_at)
        VALUES (v_company_id, r_user.id, 'owner', r_user.created_at);
    END LOOP;

    -- 5b. Backfill analysis_reports.company_id from each report owner's company
    UPDATE public.analysis_reports ar
    SET company_id = cm.company_id
    FROM public.company_memberships cm
    WHERE cm.user_id = ar.user_id
      AND ar.company_id IS NULL;

    -- 5c. Determine which company owns the existing Demo Portal stream / blocks
    SELECT ar.company_id
    INTO v_demo_company_id
    FROM public.analysis_reports ar
    WHERE ar.report_title = 'Live Demo Authentication Stream'
      AND ar.company_id IS NOT NULL
    ORDER BY ar.id ASC
    LIMIT 1;

    IF v_demo_company_id IS NULL THEN
        SELECT cm.company_id
        INTO v_demo_company_id
        FROM public.company_memberships cm
        ORDER BY CASE WHEN cm.user_id = 1 THEN 0 ELSE 1 END, cm.user_id ASC, cm.id ASC
        LIMIT 1;
    END IF;

    -- Handle edge case where blocked_ips/audit logs exist on a userless database
    SELECT pg_catalog.count(*) INTO v_blocked_cnt FROM public.blocked_ips;
    SELECT pg_catalog.count(*) INTO v_audit_cnt FROM public.firewall_audit_log;

    IF v_demo_company_id IS NULL AND (v_blocked_cnt > 0 OR v_audit_cnt > 0) THEN
        INSERT INTO public.companies (name, slug, status, created_at)
        VALUES ('Default Demo Organization', 'default-demo-organization', 'active', v_now)
        RETURNING id INTO v_demo_company_id;
    END IF;

    -- 5d. Seed Demo Portal website and link existing live stream / firewall tables
    IF v_demo_company_id IS NOT NULL THEN
        INSERT INTO public.websites (company_id, name, domain, environment, status, created_at)
        VALUES (
            v_demo_company_id,
            'Acme Demo Customer Portal',
            'security-analyzer-demo.onrender.com',
            'demo',
            'active',
            v_now
        )
        RETURNING id INTO v_demo_website_id;

        -- Link only the owning company's live demo stream report(s) to this website
        UPDATE public.analysis_reports ar
        SET website_id = v_demo_website_id
        WHERE ar.report_title = 'Live Demo Authentication Stream'
          AND ar.company_id = v_demo_company_id
          AND ar.website_id IS NULL;

        -- Attach legacy blocked_ips & firewall_audit_log records to the Demo Portal
        UPDATE public.blocked_ips
        SET company_id = v_demo_company_id,
            website_id = v_demo_website_id
        WHERE company_id IS NULL OR website_id IS NULL;

        UPDATE public.firewall_audit_log
        SET company_id = v_demo_company_id,
            website_id = v_demo_website_id
        WHERE company_id IS NULL OR website_id IS NULL;
    END IF;
END $$;

-- Enforce strict NOT NULL and website-scoped uniqueness after backfill
ALTER TABLE public.analysis_reports
    ALTER COLUMN company_id SET NOT NULL;

ALTER TABLE public.blocked_ips
    ALTER COLUMN company_id SET NOT NULL,
    ALTER COLUMN website_id SET NOT NULL,
    ADD CONSTRAINT uq_blocked_ips_website_ip UNIQUE (website_id, ip_address);

ALTER TABLE public.firewall_audit_log
    ALTER COLUMN company_id SET NOT NULL,
    ALTER COLUMN website_id SET NOT NULL;

-- Tenant performance indexes
CREATE INDEX idx_reports_company ON public.analysis_reports(company_id);
CREATE INDEX idx_reports_company_website ON public.analysis_reports(company_id, website_id);
CREATE INDEX idx_blocked_company_website ON public.blocked_ips(company_id, website_id);
CREATE INDEX idx_blocked_website_ip ON public.blocked_ips(website_id, ip_address);
CREATE INDEX idx_firewall_audit_company_website ON public.firewall_audit_log(company_id, website_id);

-- =========================================================================
-- 6. SECURITY-HARDENED CONTEXT, AUTH, TENANT, WEBSITE & FIREWALL FUNCTIONS
-- All SECURITY DEFINER functions use SET search_path = '' and pg_catalog.*.
-- =========================================================================

-- 6a. Transaction-local tenant context readers (SECURITY INVOKER)
CREATE OR REPLACE FUNCTION public.current_app_company_id()
RETURNS pg_catalog.int8 AS $$
DECLARE
    v_setting pg_catalog.text;
BEGIN
    v_setting := pg_catalog.current_setting('app.current_company_id', true);
    IF v_setting IS NULL OR v_setting = '' THEN
        RETURN NULL;
    END IF;
    RETURN v_setting::pg_catalog.int8;
END;
$$ LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '';
ALTER FUNCTION public.current_app_company_id() OWNER TO sec_auth_owner;

CREATE OR REPLACE FUNCTION public.current_app_website_id()
RETURNS pg_catalog.int8 AS $$
DECLARE
    v_setting pg_catalog.text;
BEGIN
    v_setting := pg_catalog.current_setting('app.current_website_id', true);
    IF v_setting IS NULL OR v_setting = '' THEN
        RETURN NULL;
    END IF;
    RETURN v_setting::pg_catalog.int8;
END;
$$ LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '';
ALTER FUNCTION public.current_app_website_id() OWNER TO sec_auth_owner;

-- 6b. Membership verification helper used by tenant-scoped RLS policies
CREATE OR REPLACE FUNCTION public.current_user_is_company_member(p_company_id pg_catalog.int8)
RETURNS pg_catalog.bool AS $$
DECLARE
    v_user_id pg_catalog.int8;
BEGIN
    IF p_company_id IS NULL THEN
        RETURN FALSE;
    END IF;

    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RETURN FALSE;
    END IF;

    RETURN EXISTS (
        SELECT 1
        FROM public.company_memberships cm
        JOIN public.companies c ON c.id = cm.company_id
        WHERE cm.company_id = p_company_id
          AND cm.user_id = v_user_id
          AND c.status = 'active'
    );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.current_user_is_company_member(pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6b-2. Report modification authorization helper for separated UPDATE/DELETE RLS policies
-- Allows active company owners/admins (supporting live-stream handover after owner departure)
-- or the active member who authored the report; blocks analysts from modifying others' reports.
CREATE OR REPLACE FUNCTION public.current_user_can_modify_report(
    p_company_id pg_catalog.int8,
    p_report_user_id pg_catalog.int8
) RETURNS pg_catalog.bool AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_role pg_catalog.varchar(50);
BEGIN
    IF p_company_id IS NULL THEN
        RETURN FALSE;
    END IF;

    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RETURN FALSE;
    END IF;

    SELECT cm.role
    INTO v_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = p_company_id
      AND cm.user_id = v_user_id
      AND c.status = 'active'
    LIMIT 1;

    IF v_role IS NULL THEN
        RETURN FALSE;
    END IF;

    IF v_role IN ('owner', 'admin') THEN
        RETURN TRUE;
    END IF;

    RETURN p_report_user_id IS NOT NULL AND p_report_user_id = v_user_id;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.current_user_can_modify_report(pg_catalog.int8, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6b-3. Shared hostname/domain validator used consistently by website_create & website_update
CREATE OR REPLACE FUNCTION public.website_validate_domain(p_domain pg_catalog.varchar)
RETURNS pg_catalog.text AS $$
DECLARE
    v_clean pg_catalog.text;
    v_host_part pg_catalog.text;
    v_port_str pg_catalog.text;
    v_port_num pg_catalog.int4;
BEGIN
    v_clean := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_domain::pg_catalog.text, '')));
    IF v_clean = ''
       OR pg_catalog.char_length(v_clean) > 255
       OR v_clean !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+|localhost)(:[0-9]{1,5})?$' THEN
        RAISE EXCEPTION 'Invalid website domain hostname: %', v_clean
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF pg_catalog.strpos(v_clean, ':') > 0 THEN
        v_host_part := pg_catalog.split_part(v_clean, ':', 1);
        v_port_str := pg_catalog.split_part(v_clean, ':', 2);
        v_port_num := v_port_str::pg_catalog.int4;
        IF v_port_num < 1 OR v_port_num > 65535 THEN
            RAISE EXCEPTION 'Website domain port must be between 1 and 65535: %', v_clean
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    ELSE
        v_host_part := v_clean;
    END IF;

    IF pg_catalog.char_length(v_host_part) > 253 THEN
        RAISE EXCEPTION 'Invalid website domain hostname: %', v_clean
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN v_clean;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_validate_domain(pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 6c. Preserve public.auth_register_user signature while auto-provisioning a default company
CREATE OR REPLACE FUNCTION public.auth_register_user(
    p_username pg_catalog.varchar(100),
    p_email pg_catalog.varchar(255),
    p_password_hash pg_catalog.text,
    p_salt pg_catalog.varchar(64),
    p_created_at pg_catalog.int8
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_clean_user pg_catalog.text;
    v_clean_email pg_catalog.text;
    v_company_name pg_catalog.text;
    v_company_slug pg_catalog.text;
BEGIN
    v_clean_user := pg_catalog.lower(pg_catalog.btrim(p_username::pg_catalog.text));
    v_clean_email := pg_catalog.lower(pg_catalog.btrim(p_email::pg_catalog.text));

    IF v_clean_user = v_clean_email THEN
        RAISE EXCEPTION 'Username and email cannot be identical' USING ERRCODE = 'check_violation';
    END IF;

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
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h1);
        END IF;
    END;

    IF EXISTS (
        SELECT 1 FROM public.users u
        WHERE pg_catalog.lower(u.username::pg_catalog.text) = v_clean_user
           OR pg_catalog.lower(u.email::pg_catalog.text) = v_clean_user
    ) THEN
        RAISE EXCEPTION 'Username already taken or matches an existing email' USING ERRCODE = 'unique_violation';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.users u
        WHERE pg_catalog.lower(u.email::pg_catalog.text) = v_clean_email
           OR pg_catalog.lower(u.username::pg_catalog.text) = v_clean_email
    ) THEN
        RAISE EXCEPTION 'Email already registered or matches an existing username' USING ERRCODE = 'unique_violation';
    END IF;

    INSERT INTO public.users (username, email, password_hash, salt, role, created_at)
    VALUES (v_clean_user, v_clean_email, p_password_hash, p_salt, 'analyst', p_created_at)
    RETURNING id INTO v_user_id;

    v_company_name := pg_catalog.left('Organization - ' || v_clean_user, 150);
    v_company_slug := pg_catalog.btrim(
        pg_catalog.regexp_replace(v_clean_user, '[^a-z0-9]+', '-', 'g'),
        '-'
    );
    IF v_company_slug = '' THEN
        v_company_slug := 'user';
    END IF;
    v_company_slug := pg_catalog.left('org-' || v_user_id::pg_catalog.text || '-' || v_company_slug, 100);

    INSERT INTO public.companies (name, slug, status, created_at)
    VALUES (v_company_name, v_company_slug, 'active', p_created_at)
    RETURNING id INTO v_company_id;

    INSERT INTO public.company_memberships (company_id, user_id, role, created_at)
    VALUES (v_company_id, v_user_id, 'owner', p_created_at);

    RETURN v_user_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_register_user(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6d. Atomic company + owner registration function
CREATE OR REPLACE FUNCTION public.auth_register_company_and_user(
    p_company_name pg_catalog.varchar(150),
    p_company_slug pg_catalog.varchar(100),
    p_username pg_catalog.varchar(100),
    p_email pg_catalog.varchar(255),
    p_password_hash pg_catalog.text,
    p_salt pg_catalog.varchar(64),
    p_created_at pg_catalog.int8
) RETURNS TABLE (
    user_id pg_catalog.int8,
    company_id pg_catalog.int8
) AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_clean_company_name pg_catalog.text;
    v_clean_slug pg_catalog.text;
    v_clean_user pg_catalog.text;
    v_clean_email pg_catalog.text;
BEGIN
    v_clean_company_name := pg_catalog.btrim(p_company_name::pg_catalog.text);
    v_clean_slug := pg_catalog.btrim(
        pg_catalog.regexp_replace(
            pg_catalog.lower(pg_catalog.btrim(p_company_slug::pg_catalog.text)),
            '[^a-z0-9]+',
            '-',
            'g'
        ),
        '-'
    );
    v_clean_user := pg_catalog.lower(pg_catalog.btrim(p_username::pg_catalog.text));
    v_clean_email := pg_catalog.lower(pg_catalog.btrim(p_email::pg_catalog.text));

    IF v_clean_company_name IS NULL OR v_clean_company_name = '' THEN
        RAISE EXCEPTION 'Company name cannot be empty' USING ERRCODE = 'check_violation';
    END IF;
    IF v_clean_slug IS NULL OR v_clean_slug = '' THEN
        RAISE EXCEPTION 'Company slug cannot be empty' USING ERRCODE = 'check_violation';
    END IF;
    IF v_clean_user IS NULL OR v_clean_user = '' OR v_clean_email IS NULL OR v_clean_email = '' THEN
        RAISE EXCEPTION 'Username and email are required' USING ERRCODE = 'check_violation';
    END IF;
    IF v_clean_user = v_clean_email THEN
        RAISE EXCEPTION 'Username and email cannot be identical' USING ERRCODE = 'check_violation';
    END IF;

    -- Acquire transaction advisory locks on all unique keys in sorted hash order to avoid deadlocks
    DECLARE
        v_hashes pg_catalog.int4[];
        v_h pg_catalog.int4;
    BEGIN
        SELECT pg_catalog.array_agg(DISTINCT h ORDER BY h)
        INTO v_hashes
        FROM (
            VALUES
                (pg_catalog.hashtext(v_clean_user)),
                (pg_catalog.hashtext(v_clean_email)),
                (pg_catalog.hashtext(v_clean_slug))
        ) AS locks(h);

        FOREACH v_h IN ARRAY v_hashes LOOP
            PERFORM pg_catalog.pg_advisory_xact_lock(v_h);
        END LOOP;
    END;

    IF EXISTS (
        SELECT 1 FROM public.companies c
        WHERE pg_catalog.lower(c.slug::pg_catalog.text) = v_clean_slug
    ) THEN
        RAISE EXCEPTION 'Company slug already exists' USING ERRCODE = 'unique_violation';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.users u
        WHERE pg_catalog.lower(u.username::pg_catalog.text) = v_clean_user
           OR pg_catalog.lower(u.email::pg_catalog.text) = v_clean_user
    ) THEN
        RAISE EXCEPTION 'Username already taken or matches an existing email' USING ERRCODE = 'unique_violation';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.users u
        WHERE pg_catalog.lower(u.email::pg_catalog.text) = v_clean_email
           OR pg_catalog.lower(u.username::pg_catalog.text) = v_clean_email
    ) THEN
        RAISE EXCEPTION 'Email already registered or matches an existing username' USING ERRCODE = 'unique_violation';
    END IF;

    INSERT INTO public.companies (name, slug, status, created_at)
    VALUES (pg_catalog.left(v_clean_company_name, 150), pg_catalog.left(v_clean_slug, 100), 'active', p_created_at)
    RETURNING id INTO v_company_id;

    INSERT INTO public.users (username, email, password_hash, salt, role, created_at)
    VALUES (v_clean_user, v_clean_email, p_password_hash, p_salt, 'analyst', p_created_at)
    RETURNING id INTO v_user_id;

    INSERT INTO public.company_memberships (company_id, user_id, role, created_at)
    VALUES (v_company_id, v_user_id, 'owner', p_created_at);

    RETURN QUERY SELECT v_user_id, v_company_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_register_company_and_user(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8
) OWNER TO sec_auth_owner;

-- 6e. Tenant-aware session lookup (preserves existing auth_lookup_session intact)
CREATE OR REPLACE FUNCTION public.auth_lookup_session_with_company(p_session_hash pg_catalog.varchar(64))
RETURNS TABLE (
    user_id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    role pg_catalog.varchar(50),
    expires_at pg_catalog.int8,
    company_id pg_catalog.int8,
    company_name pg_catalog.varchar(150),
    company_slug pg_catalog.varchar(100),
    company_role pg_catalog.varchar(50)
) AS $$
DECLARE
    v_now_epoch pg_catalog.int8;
BEGIN
    v_now_epoch := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;

    RETURN QUERY
    SELECT
        u.id,
        u.username,
        u.email,
        u.role,
        s.expires_at,
        cm.company_id,
        c.name,
        c.slug,
        cm.role
    FROM public.sessions s
    JOIN public.users u ON s.user_id = u.id
    LEFT JOIN LATERAL (
        SELECT m.company_id, m.role
        FROM public.company_memberships m
        JOIN public.companies co ON co.id = m.company_id
        WHERE m.user_id = u.id
          AND co.status = 'active'
        ORDER BY CASE m.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, m.created_at ASC, m.id ASC
        LIMIT 1
    ) cm ON TRUE
    LEFT JOIN public.companies c ON c.id = cm.company_id
    WHERE s.session_hash = p_session_hash
      AND s.revoked = FALSE
      AND s.expires_at > v_now_epoch
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.auth_lookup_session_with_company(pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 6f. Website creation (requires owner/admin role in current active company)
CREATE OR REPLACE FUNCTION public.website_create(
    p_name pg_catalog.varchar(150),
    p_domain pg_catalog.varchar(255),
    p_environment pg_catalog.varchar(30) DEFAULT 'production',
    p_created_at pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_member_role pg_catalog.varchar(50);
    v_clean_name pg_catalog.text;
    v_clean_domain pg_catalog.text;
    v_clean_env pg_catalog.text;
    v_now pg_catalog.int8;
    v_website_id pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    v_company_id := public.current_app_company_id();
    IF v_user_id IS NULL OR v_company_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated company context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_member_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = v_company_id
      AND cm.user_id = v_user_id
      AND c.status = 'active';

    IF v_member_role IS NULL OR v_member_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to create websites' USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_name := pg_catalog.btrim(COALESCE(p_name::pg_catalog.text, ''));
    v_clean_env := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_environment::pg_catalog.text, 'production')));

    IF v_clean_name IS NULL OR v_clean_name = '' OR pg_catalog.char_length(v_clean_name) > 150 THEN
        RAISE EXCEPTION 'Website name must be between 1 and 150 characters' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    v_clean_domain := public.website_validate_domain(p_domain);
    IF v_clean_env NOT IN ('production', 'staging', 'demo') THEN
        RAISE EXCEPTION 'Invalid website environment: %', v_clean_env USING ERRCODE = 'invalid_parameter_value';
    END IF;

    v_now := COALESCE(p_created_at, pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8);

    INSERT INTO public.websites (company_id, name, domain, environment, status, created_at)
    VALUES (
        v_company_id,
        pg_catalog.left(v_clean_name, 150),
        pg_catalog.left(v_clean_domain, 255),
        v_clean_env,
        'active',
        v_now
    )
    RETURNING id INTO v_website_id;

    RETURN v_website_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_create(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6g. Website API key issuance (stores SHA-256 hash only; verifies company ownership)
CREATE OR REPLACE FUNCTION public.website_issue_api_key(
    p_website_id pg_catalog.int8,
    p_key_prefix pg_catalog.varchar(24),
    p_key_hash pg_catalog.varchar(64),
    p_label pg_catalog.varchar(100) DEFAULT 'Default Key',
    p_created_at pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_member_role pg_catalog.varchar(50);
    v_clean_prefix pg_catalog.text;
    v_clean_hash pg_catalog.text;
    v_clean_label pg_catalog.text;
    v_now pg_catalog.int8;
    v_key_id pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    v_company_id := public.current_app_company_id();
    IF v_user_id IS NULL OR v_company_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated company context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_member_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = v_company_id
      AND cm.user_id = v_user_id
      AND c.status = 'active';

    IF v_member_role IS NULL OR v_member_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to issue API keys' USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.websites w
        WHERE w.id = p_website_id
          AND w.company_id = v_company_id
          AND w.status = 'active'
    ) THEN
        RAISE EXCEPTION 'Website % not accessible or inactive in current company', p_website_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_prefix := pg_catalog.btrim(p_key_prefix::pg_catalog.text);
    v_clean_hash := pg_catalog.lower(pg_catalog.btrim(p_key_hash::pg_catalog.text));
    v_clean_label := pg_catalog.btrim(COALESCE(p_label::pg_catalog.text, 'Default Key'));

    IF v_clean_prefix IS NULL OR v_clean_prefix = '' OR v_clean_hash IS NULL
       OR pg_catalog.char_length(v_clean_hash) != 64 OR v_clean_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Valid key_prefix and 64-character SHA-256 hex key_hash required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF v_clean_label = '' THEN
        v_clean_label := 'Default Key';
    END IF;

    v_now := COALESCE(p_created_at, pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8);

    INSERT INTO public.website_api_keys (
        company_id, website_id, key_prefix, key_hash, label, is_active, created_at
    ) VALUES (
        v_company_id,
        p_website_id,
        pg_catalog.left(v_clean_prefix, 24),
        v_clean_hash,
        pg_catalog.left(v_clean_label, 100),
        TRUE,
        v_now
    )
    RETURNING id INTO v_key_id;

    RETURN v_key_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_issue_api_key(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6h. Atomic API key rotation (revokes active keys for website and inserts new key)
CREATE OR REPLACE FUNCTION public.website_rotate_api_key(
    p_website_id pg_catalog.int8,
    p_new_key_prefix pg_catalog.varchar(24),
    p_new_key_hash pg_catalog.varchar(64),
    p_label pg_catalog.varchar(100) DEFAULT 'Rotated Key',
    p_now pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_member_role pg_catalog.varchar(50);
    v_clean_prefix pg_catalog.text;
    v_clean_hash pg_catalog.text;
    v_clean_label pg_catalog.text;
    v_ts pg_catalog.int8;
    v_key_id pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    v_company_id := public.current_app_company_id();
    IF v_user_id IS NULL OR v_company_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated company context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_member_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = v_company_id
      AND cm.user_id = v_user_id
      AND c.status = 'active';

    IF v_member_role IS NULL OR v_member_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to rotate API keys' USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM public.websites w
        WHERE w.id = p_website_id
          AND w.company_id = v_company_id
          AND w.status = 'active'
    ) THEN
        RAISE EXCEPTION 'Website % not accessible or inactive in current company', p_website_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_prefix := pg_catalog.btrim(p_new_key_prefix::pg_catalog.text);
    v_clean_hash := pg_catalog.lower(pg_catalog.btrim(p_new_key_hash::pg_catalog.text));
    v_clean_label := pg_catalog.btrim(COALESCE(p_label::pg_catalog.text, 'Rotated Key'));

    IF v_clean_prefix IS NULL OR v_clean_prefix = '' OR v_clean_hash IS NULL
       OR pg_catalog.char_length(v_clean_hash) != 64 OR v_clean_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Valid key_prefix and 64-character SHA-256 hex key_hash required'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF v_clean_label = '' THEN
        v_clean_label := 'Rotated Key';
    END IF;

    v_ts := COALESCE(p_now, pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8);

    UPDATE public.website_api_keys k
    SET is_active = FALSE,
        revoked_at = COALESCE(k.revoked_at, v_ts)
    WHERE k.website_id = p_website_id
      AND k.company_id = v_company_id
      AND k.is_active = TRUE;

    INSERT INTO public.website_api_keys (
        company_id, website_id, key_prefix, key_hash, label, is_active, created_at
    ) VALUES (
        v_company_id,
        p_website_id,
        pg_catalog.left(v_clean_prefix, 24),
        v_clean_hash,
        pg_catalog.left(v_clean_label, 100),
        TRUE,
        v_ts
    )
    RETURNING id INTO v_key_id;

    RETURN v_key_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_rotate_api_key(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6i. API key revocation (scoped strictly to current company)
CREATE OR REPLACE FUNCTION public.website_revoke_api_key(
    p_key_id pg_catalog.int8,
    p_revoked_at pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.bool AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_member_role pg_catalog.varchar(50);
    v_ts pg_catalog.int8;
    v_rows pg_catalog.int4;
BEGIN
    v_user_id := public.current_app_user_id();
    v_company_id := public.current_app_company_id();
    IF v_user_id IS NULL OR v_company_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated company context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_member_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = v_company_id
      AND cm.user_id = v_user_id
      AND c.status = 'active';

    IF v_member_role IS NULL OR v_member_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to revoke API keys' USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_ts := COALESCE(p_revoked_at, pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8);

    UPDATE public.website_api_keys k
    SET is_active = FALSE,
        revoked_at = v_ts
    WHERE k.id = p_key_id
      AND k.company_id = v_company_id
      AND k.is_active = TRUE;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows > 0;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_revoke_api_key(pg_catalog.int8, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6j. Safe API key metadata projection for dashboard UI (strictly omits key_hash)
CREATE OR REPLACE FUNCTION public.website_list_api_keys(p_website_id pg_catalog.int8 DEFAULT NULL)
RETURNS TABLE (
    key_id pg_catalog.int8,
    company_id pg_catalog.int8,
    website_id pg_catalog.int8,
    website_name pg_catalog.varchar(150),
    website_domain pg_catalog.varchar(255),
    key_prefix pg_catalog.varchar(24),
    label pg_catalog.varchar(100),
    is_active pg_catalog.bool,
    created_at pg_catalog.int8,
    last_used_at pg_catalog.int8,
    revoked_at pg_catalog.int8
) AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    v_company_id := public.current_app_company_id();
    IF v_user_id IS NULL OR v_company_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated company context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NOT public.current_user_is_company_member(v_company_id) THEN
        RAISE EXCEPTION 'User does not belong to active company' USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN QUERY
    SELECT
        k.id,
        k.company_id,
        k.website_id,
        w.name,
        w.domain,
        k.key_prefix,
        k.label,
        k.is_active,
        k.created_at,
        k.last_used_at,
        k.revoked_at
    FROM public.website_api_keys k
    JOIN public.websites w ON w.id = k.website_id AND w.company_id = k.company_id
    WHERE k.company_id = v_company_id
      AND (p_website_id IS NULL OR k.website_id = p_website_id)
    ORDER BY k.created_at DESC, k.id DESC;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_list_api_keys(pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6k. Ingestion API key authentication helper (verifies hash, active company & website)
CREATE OR REPLACE FUNCTION public.api_authenticate_website_key(p_key_hash pg_catalog.varchar(64))
RETURNS TABLE (
    company_id pg_catalog.int8,
    company_name pg_catalog.varchar(150),
    company_status pg_catalog.varchar(30),
    website_id pg_catalog.int8,
    website_name pg_catalog.varchar(150),
    website_domain pg_catalog.varchar(255),
    website_status pg_catalog.varchar(30),
    owner_user_id pg_catalog.int8,
    api_key_id pg_catalog.int8
) AS $$
DECLARE
    v_clean_hash pg_catalog.text;
    v_now pg_catalog.int8;
    v_key_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_company_name pg_catalog.varchar(150);
    v_company_status pg_catalog.varchar(30);
    v_website_id pg_catalog.int8;
    v_website_name pg_catalog.varchar(150);
    v_website_domain pg_catalog.varchar(255);
    v_website_status pg_catalog.varchar(30);
    v_owner_user_id pg_catalog.int8;
BEGIN
    v_clean_hash := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_key_hash::pg_catalog.text, '')));
    IF pg_catalog.char_length(v_clean_hash) != 64 THEN
        RETURN;
    END IF;

    v_now := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;

    SELECT
        c.id,
        c.name,
        c.status,
        w.id,
        w.name,
        w.domain,
        w.status,
        owner_m.user_id,
        k.id
    INTO
        v_company_id,
        v_company_name,
        v_company_status,
        v_website_id,
        v_website_name,
        v_website_domain,
        v_website_status,
        v_owner_user_id,
        v_key_id
    FROM public.website_api_keys k
    JOIN public.websites w ON w.id = k.website_id AND w.company_id = k.company_id
    JOIN public.companies c ON c.id = k.company_id
    LEFT JOIN LATERAL (
        SELECT cm.user_id
        FROM public.company_memberships cm
        WHERE cm.company_id = c.id
        ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.id ASC
        LIMIT 1
    ) owner_m ON TRUE
    WHERE k.key_hash = v_clean_hash
      AND k.is_active = TRUE
      AND k.revoked_at IS NULL
      AND w.status = 'active'
      AND c.status = 'active'
    LIMIT 1;

    IF v_key_id IS NULL THEN
        RETURN;
    END IF;

    UPDATE public.website_api_keys k
    SET last_used_at = v_now
    WHERE k.id = v_key_id;

    RETURN QUERY SELECT
        v_company_id,
        v_company_name,
        v_company_status,
        v_website_id,
        v_website_name,
        v_website_domain,
        v_website_status,
        v_owner_user_id,
        v_key_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.api_authenticate_website_key(pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 6l. Update firewall_add_blocked_ip (owned by sec_data_owner)
-- Enforces trusted transaction-local tenant GUCs and per-website IP uniqueness.
CREATE OR REPLACE FUNCTION public.firewall_add_blocked_ip(
    p_ip_address pg_catalog.varchar,
    p_reason pg_catalog.text,
    p_severity pg_catalog.varchar DEFAULT 'High',
    p_blocked_by_user pg_catalog.varchar DEFAULT 'Automated Security Analyzer',
    p_duration_minutes pg_catalog.int4 DEFAULT 60,
    p_firewall_rule_id pg_catalog.varchar DEFAULT NULL,
    p_blocked_at pg_catalog.int8 DEFAULT NULL,
    p_expires_at pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_company_id pg_catalog.int8;
    v_website_id pg_catalog.int8;
    v_clean_ip pg_catalog.text;
    v_clean_reason pg_catalog.text;
    v_severity pg_catalog.varchar(20);
    v_blocked_by pg_catalog.varchar(100);
    v_blocked_at pg_catalog.int8;
    v_expires_at pg_catalog.int8;
    v_rule_id pg_catalog.varchar(100);
    v_block_id pg_catalog.int8;
BEGIN
    v_company_id := public.current_app_company_id();
    v_website_id := public.current_app_website_id();
    IF v_company_id IS NULL OR v_website_id IS NULL THEN
        RAISE EXCEPTION 'Tenant company_id and website_id context required to block IPs'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_ip := pg_catalog.btrim(p_ip_address::pg_catalog.text);
    IF v_clean_ip IS NULL OR v_clean_ip = '' THEN
        RAISE EXCEPTION 'IP address cannot be empty' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    v_clean_reason := pg_catalog.btrim(p_reason);
    IF v_clean_reason IS NULL OR v_clean_reason = '' THEN
        RAISE EXCEPTION 'Reason cannot be empty' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_duration_minutes IS NULL OR p_duration_minutes <= 0 THEN
        RAISE EXCEPTION 'Duration must be greater than zero' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_severity IS NULL OR pg_catalog.btrim(p_severity::pg_catalog.text) = '' THEN
        v_severity := 'High';
    ELSE
        v_severity := pg_catalog.btrim(p_severity::pg_catalog.text)::pg_catalog.varchar(20);
    END IF;

    IF p_blocked_by_user IS NULL OR pg_catalog.btrim(p_blocked_by_user::pg_catalog.text) = '' THEN
        v_blocked_by := 'Automated Security Analyzer';
    ELSE
        v_blocked_by := pg_catalog.btrim(p_blocked_by_user::pg_catalog.text)::pg_catalog.varchar(100);
    END IF;

    IF p_blocked_at IS NOT NULL THEN
        v_blocked_at := p_blocked_at;
    ELSE
        v_blocked_at := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;
    END IF;

    IF p_expires_at IS NOT NULL THEN
        v_expires_at := p_expires_at;
    ELSE
        v_expires_at := v_blocked_at + (p_duration_minutes::pg_catalog.int8 * 60);
    END IF;

    IF p_firewall_rule_id IS NOT NULL AND pg_catalog.btrim(p_firewall_rule_id::pg_catalog.text) != '' THEN
        v_rule_id := pg_catalog.btrim(p_firewall_rule_id::pg_catalog.text)::pg_catalog.varchar(100);
    ELSE
        v_rule_id := pg_catalog.left('APP-BLK-W' || v_website_id::pg_catalog.text || '-' || v_clean_ip || '-' || v_blocked_at::pg_catalog.text, 100)::pg_catalog.varchar(100);
    END IF;

    INSERT INTO public.blocked_ips (
        company_id,
        website_id,
        ip_address,
        reason,
        severity,
        blocked_by_user,
        blocked_at,
        duration_minutes,
        expires_at,
        status,
        firewall_rule_id
    ) VALUES (
        v_company_id,
        v_website_id,
        v_clean_ip::pg_catalog.varchar(50),
        v_clean_reason,
        v_severity,
        v_blocked_by,
        v_blocked_at,
        p_duration_minutes,
        v_expires_at,
        'ACTIVE',
        v_rule_id
    )
    ON CONFLICT (website_id, ip_address) DO UPDATE
    SET status = 'ACTIVE',
        reason = EXCLUDED.reason,
        severity = EXCLUDED.severity,
        blocked_by_user = EXCLUDED.blocked_by_user,
        blocked_at = EXCLUDED.blocked_at,
        duration_minutes = EXCLUDED.duration_minutes,
        expires_at = EXCLUDED.expires_at,
        firewall_rule_id = EXCLUDED.firewall_rule_id
    RETURNING id INTO v_block_id;

    RETURN v_block_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.firewall_add_blocked_ip(
    pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int4, pg_catalog.varchar, pg_catalog.int8, pg_catalog.int8
) OWNER TO sec_data_owner;

-- 6m. Update firewall_record_audit (owned by sec_data_owner)
-- Enforces trusted transaction-local tenant GUCs on every audit record.
CREATE OR REPLACE FUNCTION public.firewall_record_audit(
    p_ip_address pg_catalog.varchar,
    p_action pg_catalog.varchar DEFAULT 'APP_BLOCK',
    p_status pg_catalog.varchar DEFAULT 'SUCCESS',
    p_command_executed pg_catalog.text DEFAULT '',
    p_system_response pg_catalog.text DEFAULT NULL,
    p_executed_at pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_company_id pg_catalog.int8;
    v_website_id pg_catalog.int8;
    v_clean_ip pg_catalog.text;
    v_clean_action pg_catalog.varchar(50);
    v_clean_status pg_catalog.varchar(50);
    v_command pg_catalog.text;
    v_executed_at pg_catalog.int8;
    v_audit_id pg_catalog.int8;
BEGIN
    v_company_id := public.current_app_company_id();
    v_website_id := public.current_app_website_id();
    IF v_company_id IS NULL OR v_website_id IS NULL THEN
        RAISE EXCEPTION 'Tenant company_id and website_id context required to record firewall audit logs'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_ip := pg_catalog.btrim(p_ip_address::pg_catalog.text);
    IF v_clean_ip IS NULL OR v_clean_ip = '' THEN
        RAISE EXCEPTION 'IP address cannot be empty' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_action IS NULL OR pg_catalog.btrim(p_action::pg_catalog.text) = '' THEN
        v_clean_action := 'APP_BLOCK';
    ELSE
        v_clean_action := pg_catalog.btrim(p_action::pg_catalog.text)::pg_catalog.varchar(50);
    END IF;

    IF p_status IS NULL OR pg_catalog.btrim(p_status::pg_catalog.text) = '' THEN
        v_clean_status := 'SUCCESS';
    ELSE
        v_clean_status := pg_catalog.btrim(p_status::pg_catalog.text)::pg_catalog.varchar(50);
    END IF;

    v_command := COALESCE(p_command_executed, '');

    IF p_executed_at IS NOT NULL THEN
        v_executed_at := p_executed_at;
    ELSE
        v_executed_at := pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8;
    END IF;

    INSERT INTO public.firewall_audit_log (
        company_id,
        website_id,
        ip_address,
        action,
        status,
        command_executed,
        system_response,
        executed_at
    ) VALUES (
        v_company_id,
        v_website_id,
        v_clean_ip::pg_catalog.varchar(50),
        v_clean_action,
        v_clean_status,
        v_command,
        p_system_response,
        v_executed_at
    )
    RETURNING id INTO v_audit_id;

    RETURN v_audit_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.firewall_record_audit(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.text, pg_catalog.int8
) OWNER TO sec_data_owner;

-- 6n. List active companies accessible to current authenticated user
CREATE OR REPLACE FUNCTION public.company_list_for_current_user()
RETURNS TABLE (
    company_id pg_catalog.int8,
    name pg_catalog.varchar(150),
    slug pg_catalog.varchar(100),
    status pg_catalog.varchar(30),
    created_at pg_catalog.int8,
    role pg_catalog.varchar(50)
) AS $$
DECLARE
    v_user_id pg_catalog.int8;
BEGIN
    v_user_id := public.current_app_user_id();
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated user context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN QUERY
    SELECT c.id, c.name, c.slug, c.status, c.created_at, cm.role
    FROM public.companies c
    JOIN public.company_memberships cm ON cm.company_id = c.id
    WHERE cm.user_id = v_user_id
      AND c.status = 'active'
    ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.created_at ASC, cm.id ASC;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.company_list_for_current_user() OWNER TO sec_auth_owner;

-- 6o. List safe company member metadata for verified members of p_company_id (omits password_hash & salt)
CREATE OR REPLACE FUNCTION public.company_list_members(p_company_id pg_catalog.int8)
RETURNS TABLE (
    membership_id pg_catalog.int8,
    company_id pg_catalog.int8,
    user_id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    role pg_catalog.varchar(50),
    created_at pg_catalog.int8
) AS $$
DECLARE
    v_actor_id pg_catalog.int8;
BEGIN
    v_actor_id := public.current_app_user_id();
    IF v_actor_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated user context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.company_memberships cm_chk
        JOIN public.companies c_chk ON c_chk.id = cm_chk.company_id
        WHERE cm_chk.company_id = p_company_id
          AND cm_chk.user_id = v_actor_id
          AND c_chk.status = 'active'
    ) THEN
        RAISE EXCEPTION 'Access denied: User does not belong to active company %', p_company_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN QUERY
    SELECT cm.id, cm.company_id, cm.user_id, u.username, u.email, cm.role, cm.created_at
    FROM public.company_memberships cm
    JOIN public.users u ON u.id = cm.user_id
    WHERE cm.company_id = p_company_id
    ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, u.username ASC;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.company_list_members(pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6p. Add an existing user to p_company_id (enforces owner/admin checks & blocks admin->owner escalation)
CREATE OR REPLACE FUNCTION public.company_add_member(
    p_company_id pg_catalog.int8,
    p_identifier pg_catalog.varchar(255),
    p_role pg_catalog.varchar(50) DEFAULT 'analyst',
    p_created_at pg_catalog.int8 DEFAULT NULL
) RETURNS TABLE (
    membership_id pg_catalog.int8,
    company_id pg_catalog.int8,
    user_id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    role pg_catalog.varchar(50),
    created_at pg_catalog.int8
) AS $$
DECLARE
    v_actor_id pg_catalog.int8;
    v_actor_role pg_catalog.varchar(50);
    v_clean_identifier pg_catalog.text;
    v_clean_role pg_catalog.text;
    v_target_user_id pg_catalog.int8;
    v_target_username pg_catalog.varchar(100);
    v_target_email pg_catalog.varchar(255);
    v_now pg_catalog.int8;
    v_membership_id pg_catalog.int8;
BEGIN
    v_actor_id := public.current_app_user_id();
    IF v_actor_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated user context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_actor_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = p_company_id
      AND cm.user_id = v_actor_id
      AND c.status = 'active';

    IF v_actor_role IS NULL OR v_actor_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to add members'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_role := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_role::pg_catalog.text, 'analyst')));
    IF v_clean_role NOT IN ('owner', 'admin', 'analyst') THEN
        RAISE EXCEPTION 'Invalid company role: %', v_clean_role USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF v_clean_role = 'owner' AND v_actor_role != 'owner' THEN
        RAISE EXCEPTION 'Only a company owner can assign the owner role'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_identifier := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_identifier::pg_catalog.text, '')));
    IF v_clean_identifier = '' THEN
        RAISE EXCEPTION 'Target username or email is required' USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT u.id, u.username, u.email
    INTO v_target_user_id, v_target_username, v_target_email
    FROM public.users u
    WHERE pg_catalog.lower(u.username::pg_catalog.text) = v_clean_identifier
       OR pg_catalog.lower(u.email::pg_catalog.text) = v_clean_identifier
    LIMIT 1;

    IF v_target_user_id IS NULL THEN
        RAISE EXCEPTION 'Target user was not found' USING ERRCODE = 'no_data_found';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.company_memberships cm_dup
        WHERE cm_dup.company_id = p_company_id AND cm_dup.user_id = v_target_user_id
    ) THEN
        RAISE EXCEPTION 'User is already a member of this company' USING ERRCODE = 'unique_violation';
    END IF;

    v_now := COALESCE(p_created_at, pg_catalog.date_part('epoch', pg_catalog.now())::pg_catalog.int8);

    INSERT INTO public.company_memberships (company_id, user_id, role, created_at)
    VALUES (p_company_id, v_target_user_id, v_clean_role, v_now)
    RETURNING id INTO v_membership_id;

    RETURN QUERY SELECT
        v_membership_id,
        p_company_id,
        v_target_user_id,
        v_target_username,
        v_target_email,
        v_clean_role::pg_catalog.varchar(50),
        v_now;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.company_add_member(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6q. Update a company member's role (prevents privilege escalation and last-owner demotion)
CREATE OR REPLACE FUNCTION public.company_update_member_role(
    p_company_id pg_catalog.int8,
    p_target_user_id pg_catalog.int8,
    p_new_role pg_catalog.varchar(50)
) RETURNS TABLE (
    membership_id pg_catalog.int8,
    company_id pg_catalog.int8,
    user_id pg_catalog.int8,
    username pg_catalog.varchar(100),
    email pg_catalog.varchar(255),
    role pg_catalog.varchar(50)
) AS $$
DECLARE
    v_actor_id pg_catalog.int8;
    v_actor_role pg_catalog.varchar(50);
    v_clean_role pg_catalog.text;
    v_membership_id pg_catalog.int8;
    v_target_current_role pg_catalog.varchar(50);
    v_target_username pg_catalog.varchar(100);
    v_target_email pg_catalog.varchar(255);
    v_owner_cnt pg_catalog.int4;
BEGIN
    v_actor_id := public.current_app_user_id();
    IF v_actor_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated user context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_actor_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = p_company_id
      AND cm.user_id = v_actor_id
      AND c.status = 'active';

    IF v_actor_role IS NULL OR v_actor_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to update roles'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    v_clean_role := pg_catalog.lower(pg_catalog.btrim(COALESCE(p_new_role::pg_catalog.text, '')));
    IF v_clean_role NOT IN ('owner', 'admin', 'analyst') THEN
        RAISE EXCEPTION 'Invalid company role: %', v_clean_role USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF v_clean_role = 'owner' AND v_actor_role != 'owner' THEN
        RAISE EXCEPTION 'Only a company owner can grant the owner role'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Serialize concurrent role changes in this company to protect the last-owner invariant
    PERFORM 1 FROM public.company_memberships cm_lock WHERE cm_lock.company_id = p_company_id FOR UPDATE;

    SELECT cm.id, cm.role, u.username, u.email
    INTO v_membership_id, v_target_current_role, v_target_username, v_target_email
    FROM public.company_memberships cm
    JOIN public.users u ON u.id = cm.user_id
    WHERE cm.company_id = p_company_id
      AND cm.user_id = p_target_user_id
    LIMIT 1;

    IF v_membership_id IS NULL THEN
        RAISE EXCEPTION 'Target user is not a member of this company' USING ERRCODE = 'no_data_found';
    END IF;

    IF v_target_current_role = 'owner' AND v_actor_role != 'owner' THEN
        RAISE EXCEPTION 'Only a company owner can modify another owner role'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF v_target_current_role = 'owner' AND v_clean_role != 'owner' THEN
        SELECT pg_catalog.count(*)::pg_catalog.int4
        INTO v_owner_cnt
        FROM public.company_memberships cm_cnt
        WHERE cm_cnt.company_id = p_company_id
          AND cm_cnt.role = 'owner';

        IF v_owner_cnt <= 1 THEN
            RAISE EXCEPTION 'Company must retain at least one owner' USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    UPDATE public.company_memberships cm_upd
    SET role = v_clean_role
    WHERE cm_upd.id = v_membership_id
      AND cm_upd.company_id = p_company_id;

    RETURN QUERY SELECT
        v_membership_id,
        p_company_id,
        p_target_user_id,
        v_target_username,
        v_target_email,
        v_clean_role::pg_catalog.varchar(50);
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.company_update_member_role(pg_catalog.int8, pg_catalog.int8, pg_catalog.varchar) OWNER TO sec_auth_owner;

-- 6r. Remove a company member (protects owner permissions and last remaining owner)
CREATE OR REPLACE FUNCTION public.company_remove_member(
    p_company_id pg_catalog.int8,
    p_target_user_id pg_catalog.int8
) RETURNS pg_catalog.bool AS $$
DECLARE
    v_actor_id pg_catalog.int8;
    v_actor_role pg_catalog.varchar(50);
    v_target_role pg_catalog.varchar(50);
    v_owner_cnt pg_catalog.int4;
    v_rows pg_catalog.int4;
BEGIN
    v_actor_id := public.current_app_user_id();
    IF v_actor_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated user context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_actor_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = p_company_id
      AND cm.user_id = v_actor_id
      AND c.status = 'active';

    IF v_actor_role IS NULL OR v_actor_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to remove members'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    -- Serialize concurrent removals in this company to protect the last-owner invariant
    PERFORM 1 FROM public.company_memberships cm_lock WHERE cm_lock.company_id = p_company_id FOR UPDATE;

    SELECT cm.role
    INTO v_target_role
    FROM public.company_memberships cm
    WHERE cm.company_id = p_company_id
      AND cm.user_id = p_target_user_id
    LIMIT 1;

    IF v_target_role IS NULL THEN
        RETURN FALSE;
    END IF;

    IF v_target_role = 'owner' THEN
        IF v_actor_role != 'owner' THEN
            RAISE EXCEPTION 'Only a company owner can remove another owner'
                USING ERRCODE = 'insufficient_privilege';
        END IF;

        SELECT pg_catalog.count(*)::pg_catalog.int4
        INTO v_owner_cnt
        FROM public.company_memberships cm_cnt
        WHERE cm_cnt.company_id = p_company_id
          AND cm_cnt.role = 'owner';

        IF v_owner_cnt <= 1 THEN
            RAISE EXCEPTION 'Cannot remove the last remaining owner of the company' USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    DELETE FROM public.company_memberships cm_del
    WHERE cm_del.company_id = p_company_id
      AND cm_del.user_id = p_target_user_id;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows > 0;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.company_remove_member(pg_catalog.int8, pg_catalog.int8) OWNER TO sec_auth_owner;

-- 6s. Update website details or activation status strictly within active company context
CREATE OR REPLACE FUNCTION public.website_update(
    p_website_id pg_catalog.int8,
    p_name pg_catalog.varchar(150) DEFAULT NULL,
    p_domain pg_catalog.varchar(255) DEFAULT NULL,
    p_environment pg_catalog.varchar(30) DEFAULT NULL,
    p_status pg_catalog.varchar(30) DEFAULT NULL
) RETURNS TABLE (
    id pg_catalog.int8,
    company_id pg_catalog.int8,
    name pg_catalog.varchar(150),
    domain pg_catalog.varchar(255),
    environment pg_catalog.varchar(30),
    status pg_catalog.varchar(30),
    created_at pg_catalog.int8
) AS $$
DECLARE
    v_user_id pg_catalog.int8;
    v_company_id pg_catalog.int8;
    v_member_role pg_catalog.varchar(50);
    v_cur_name pg_catalog.varchar(150);
    v_cur_domain pg_catalog.varchar(255);
    v_cur_env pg_catalog.varchar(30);
    v_cur_status pg_catalog.varchar(30);
    v_created_at pg_catalog.int8;
    v_new_name pg_catalog.text;
    v_new_domain pg_catalog.text;
    v_new_env pg_catalog.text;
    v_new_status pg_catalog.text;
BEGIN
    v_user_id := public.current_app_user_id();
    v_company_id := public.current_app_company_id();
    IF v_user_id IS NULL OR v_company_id IS NULL THEN
        RAISE EXCEPTION 'Authenticated company context required' USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT cm.role
    INTO v_member_role
    FROM public.company_memberships cm
    JOIN public.companies c ON c.id = cm.company_id
    WHERE cm.company_id = v_company_id
      AND cm.user_id = v_user_id
      AND c.status = 'active';

    IF v_member_role IS NULL OR v_member_role NOT IN ('owner', 'admin') THEN
        RAISE EXCEPTION 'Company owner or admin privilege required to update websites'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    SELECT w.name, w.domain, w.environment, w.status, w.created_at
    INTO v_cur_name, v_cur_domain, v_cur_env, v_cur_status, v_created_at
    FROM public.websites w
    WHERE w.id = p_website_id
      AND w.company_id = v_company_id
    FOR UPDATE;

    IF v_created_at IS NULL THEN
        RAISE EXCEPTION 'Website % not found in active company', p_website_id
            USING ERRCODE = 'no_data_found';
    END IF;

    IF p_name IS NOT NULL THEN
        v_new_name := pg_catalog.btrim(p_name::pg_catalog.text);
        IF v_new_name = '' OR pg_catalog.char_length(v_new_name) > 150 THEN
            RAISE EXCEPTION 'Website name must be between 1 and 150 characters'
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    ELSE
        v_new_name := v_cur_name::pg_catalog.text;
    END IF;

    IF p_domain IS NOT NULL THEN
        v_new_domain := public.website_validate_domain(p_domain);
    ELSE
        v_new_domain := v_cur_domain::pg_catalog.text;
    END IF;

    IF p_environment IS NOT NULL THEN
        v_new_env := pg_catalog.lower(pg_catalog.btrim(p_environment::pg_catalog.text));
        IF v_new_env NOT IN ('production', 'staging', 'demo') THEN
            RAISE EXCEPTION 'Invalid website environment: %', v_new_env
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    ELSE
        v_new_env := v_cur_env::pg_catalog.text;
    END IF;

    IF p_status IS NOT NULL THEN
        v_new_status := pg_catalog.lower(pg_catalog.btrim(p_status::pg_catalog.text));
        IF v_new_status NOT IN ('active', 'disabled') THEN
            RAISE EXCEPTION 'Invalid website status: %', v_new_status
                USING ERRCODE = 'invalid_parameter_value';
        END IF;
    ELSE
        v_new_status := v_cur_status::pg_catalog.text;
    END IF;

    UPDATE public.websites w_upd
    SET name = v_new_name,
        domain = v_new_domain,
        environment = v_new_env,
        status = v_new_status
    WHERE w_upd.id = p_website_id
      AND w_upd.company_id = v_company_id;

    RETURN QUERY SELECT
        p_website_id,
        v_company_id,
        v_new_name::pg_catalog.varchar(150),
        v_new_domain::pg_catalog.varchar(255),
        v_new_env::pg_catalog.varchar(30),
        v_new_status::pg_catalog.varchar(30),
        v_created_at;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.website_update(
    pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar
) OWNER TO sec_auth_owner;

-- 6t. Safe resolver for the seeded active Demo Portal website during legacy key transition
CREATE OR REPLACE FUNCTION public.api_resolve_demo_website()
RETURNS TABLE (
    company_id pg_catalog.int8,
    website_id pg_catalog.int8,
    website_name pg_catalog.varchar(150),
    website_domain pg_catalog.varchar(255),
    owner_user_id pg_catalog.int8
) AS $$
BEGIN
    RETURN QUERY
    SELECT
        w.company_id,
        w.id,
        w.name,
        w.domain,
        owner_m.user_id
    FROM public.websites w
    JOIN public.companies c ON c.id = w.company_id
    JOIN LATERAL (
        SELECT cm.user_id
        FROM public.company_memberships cm
        WHERE cm.company_id = w.company_id
        ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.id ASC
        LIMIT 1
    ) owner_m ON TRUE
    WHERE w.environment = 'demo'
      AND w.status = 'active'
      AND c.status = 'active'
    ORDER BY w.id ASC
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '';
ALTER FUNCTION public.api_resolve_demo_website() OWNER TO sec_auth_owner;

-- =========================================================================
-- 7. EXPLICIT OBJECT PRIVILEGES & TENANT-SCOPED RLS POLICIES
-- =========================================================================

-- Revoke all privileges on new tables & sequences from untrusted roles
REVOKE ALL ON public.companies, public.company_memberships, public.websites, public.website_api_keys
    FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON SEQUENCE public.companies_id_seq, public.company_memberships_id_seq, public.websites_id_seq, public.website_api_keys_id_seq
    FROM PUBLIC, anon, authenticated, service_role;

-- website_api_keys contains secret hashes: deny all direct access from sec_app_user
REVOKE ALL ON public.website_api_keys FROM sec_app_user;
REVOKE ALL ON SEQUENCE public.website_api_keys_id_seq FROM sec_app_user;

-- Grant read-only SELECT on tenant metadata tables to sec_app_user (strictly RLS-filtered; writes via SECURITY DEFINER RPCs)
GRANT SELECT ON public.companies, public.company_memberships, public.websites TO sec_app_user;

-- Revoke function execution from public/untrusted roles and grant exclusively to sec_app_user
REVOKE ALL ON FUNCTION public.current_app_company_id() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.current_app_website_id() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.current_user_is_company_member(pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.current_user_can_modify_report(pg_catalog.int8, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_validate_domain(pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_register_user(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8
) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_register_company_and_user(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8
) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.auth_lookup_session_with_company(pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_create(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_issue_api_key(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_rotate_api_key(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_revoke_api_key(pg_catalog.int8, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_list_api_keys(pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.api_authenticate_website_key(pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.firewall_add_blocked_ip(
    pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int4, pg_catalog.varchar, pg_catalog.int8, pg_catalog.int8
) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.firewall_record_audit(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.text, pg_catalog.int8
) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.company_list_for_current_user() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.company_list_members(pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.company_add_member(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.company_update_member_role(pg_catalog.int8, pg_catalog.int8, pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.company_remove_member(pg_catalog.int8, pg_catalog.int8) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.website_update(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.api_resolve_demo_website() FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION public.current_app_company_id() TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.current_app_website_id() TO sec_app_user;
-- Grant context-reader EXECUTE to sec_data_owner so SECURITY DEFINER firewall functions
-- (firewall_add_blocked_ip, firewall_record_audit) can inspect app.current_company_id/website_id
GRANT EXECUTE ON FUNCTION public.current_app_company_id() TO sec_data_owner;
GRANT EXECUTE ON FUNCTION public.current_app_website_id() TO sec_data_owner;
GRANT EXECUTE ON FUNCTION public.current_user_is_company_member(pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.current_user_can_modify_report(pg_catalog.int8, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_validate_domain(pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_register_user(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8
) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_register_company_and_user(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.int8
) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.auth_lookup_session_with_company(pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_create(pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_issue_api_key(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_rotate_api_key(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_revoke_api_key(pg_catalog.int8, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_list_api_keys(pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.api_authenticate_website_key(pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.firewall_add_blocked_ip(
    pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int4, pg_catalog.varchar, pg_catalog.int8, pg_catalog.int8
) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.firewall_record_audit(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.text, pg_catalog.int8
) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.company_list_for_current_user() TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.company_list_members(pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.company_add_member(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.company_update_member_role(pg_catalog.int8, pg_catalog.int8, pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.company_remove_member(pg_catalog.int8, pg_catalog.int8) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.website_update(pg_catalog.int8, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar) TO sec_app_user;
GRANT EXECUTE ON FUNCTION public.api_resolve_demo_website() TO sec_app_user;

-- Enable RLS on all new tables
ALTER TABLE public.companies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.company_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.websites ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.website_api_keys ENABLE ROW LEVEL SECURITY;

-- Replace Phase 1 single-tenant policies with strict company/tenant policies
DROP POLICY IF EXISTS reports_user_isolation ON public.analysis_reports;
DROP POLICY IF EXISTS alerts_user_isolation ON public.alerts;
DROP POLICY IF EXISTS logs_user_isolation ON public.raw_logs;
DROP POLICY IF EXISTS blocked_ips_view ON public.blocked_ips;
DROP POLICY IF EXISTS firewall_audit_view ON public.firewall_audit_log;

-- Tenant metadata policies (read-only for authenticated company members)
CREATE POLICY companies_member_view ON public.companies
    FOR SELECT
    USING (id = public.current_app_company_id() AND public.current_user_is_company_member(id));

CREATE POLICY memberships_member_view ON public.company_memberships
    FOR SELECT
    USING (company_id = public.current_app_company_id() AND public.current_user_is_company_member(company_id));

CREATE POLICY websites_member_view ON public.websites
    FOR SELECT
    USING (company_id = public.current_app_company_id() AND public.current_user_is_company_member(company_id));

-- Tenant security data policies (separated SELECT, INSERT, UPDATE, DELETE policies)
CREATE POLICY reports_tenant_select ON public.analysis_reports
    FOR SELECT
    USING (
        company_id = public.current_app_company_id()
        AND public.current_user_is_company_member(company_id)
    );

CREATE POLICY reports_tenant_insert ON public.analysis_reports
    FOR INSERT
    WITH CHECK (
        user_id = public.current_app_user_id()
        AND company_id = public.current_app_company_id()
        AND public.current_user_is_company_member(company_id)
    );

-- Allows the authoring analyst OR an active company owner/admin to update company reports
-- (preserves live stream updates after original owner departure while keeping strict company isolation)
CREATE POLICY reports_tenant_update ON public.analysis_reports
    FOR UPDATE
    USING (
        company_id = public.current_app_company_id()
        AND public.current_user_can_modify_report(company_id, user_id)
    )
    WITH CHECK (
        company_id = public.current_app_company_id()
        AND public.current_user_can_modify_report(company_id, user_id)
    );

-- Prevents ordinary analysts from deleting other users' reports while allowing owners/admins
-- and authors to delete strictly within their active company
CREATE POLICY reports_tenant_delete ON public.analysis_reports
    FOR DELETE
    USING (
        company_id = public.current_app_company_id()
        AND public.current_user_can_modify_report(company_id, user_id)
    );

CREATE POLICY alerts_tenant_isolation ON public.alerts
    FOR SELECT
    USING (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_is_company_member(company_id)
        )
    );

CREATE POLICY alerts_tenant_insert ON public.alerts
    FOR INSERT
    WITH CHECK (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    );

CREATE POLICY alerts_tenant_update_delete ON public.alerts
    FOR UPDATE
    USING (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    )
    WITH CHECK (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    );

CREATE POLICY alerts_tenant_delete ON public.alerts
    FOR DELETE
    USING (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    );

CREATE POLICY logs_tenant_isolation ON public.raw_logs
    FOR SELECT
    USING (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_is_company_member(company_id)
        )
    );

CREATE POLICY logs_tenant_insert ON public.raw_logs
    FOR INSERT
    WITH CHECK (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    );

CREATE POLICY logs_tenant_update ON public.raw_logs
    FOR UPDATE
    USING (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    )
    WITH CHECK (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    );

CREATE POLICY logs_tenant_delete ON public.raw_logs
    FOR DELETE
    USING (
        report_id IN (
            SELECT id FROM public.analysis_reports
            WHERE company_id = public.current_app_company_id()
              AND public.current_user_can_modify_report(company_id, user_id)
        )
    );

CREATE POLICY blocked_ips_tenant_view ON public.blocked_ips
    FOR SELECT
    USING (
        company_id = public.current_app_company_id()
        AND public.current_user_is_company_member(company_id)
        AND (public.current_app_website_id() IS NULL OR website_id = public.current_app_website_id())
    );

CREATE POLICY firewall_audit_tenant_view ON public.firewall_audit_log
    FOR SELECT
    USING (
        company_id = public.current_app_company_id()
        AND public.current_user_is_company_member(company_id)
        AND (public.current_app_website_id() IS NULL OR website_id = public.current_app_website_id())
    );

-- =========================================================================
-- 8. REVOKE TEMPORARY SETUP PRIVILEGES & POST-MIGRATION ASSERTIONS
-- =========================================================================
REVOKE CREATE ON SCHEMA public FROM sec_auth_owner, sec_data_owner, postgres;
-- Revoke only temporary memberships granted by this migration; preserve
-- pre-existing Supabase administrative grants from supabase_admin.
REVOKE sec_auth_owner, sec_data_owner FROM postgres GRANTED BY CURRENT_USER;

DO $$
DECLARE
    v_table_cnt pg_catalog.int4;
    v_rls_cnt pg_catalog.int4;
    v_null_cnt pg_catalog.int8;
    v_orphan_users pg_catalog.int8;
    v_func_cnt pg_catalog.int4;
BEGIN
    SELECT pg_catalog.count(*)::pg_catalog.int4
    INTO v_table_cnt
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
    WHERE n.nspname = 'public'
      AND c.relname IN ('companies', 'company_memberships', 'websites', 'website_api_keys')
      AND c.relkind = 'r'
      AND r.rolname = 'sec_auth_owner';

    IF v_table_cnt != 4 THEN
        RAISE EXCEPTION 'Post-migration check failed: expected 4 multi-tenant tables owned by sec_auth_owner, found %', v_table_cnt;
    END IF;

    SELECT pg_catalog.count(*)::pg_catalog.int4
    INTO v_rls_cnt
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname IN (
          'users', 'sessions', 'companies', 'company_memberships', 'websites', 'website_api_keys',
          'analysis_reports', 'raw_logs', 'alerts', 'blocked_ips', 'firewall_audit_log'
      )
      AND c.relrowsecurity = TRUE;

    IF v_rls_cnt != 11 THEN
        RAISE EXCEPTION 'Post-migration check failed: expected RLS enabled on 11 tables, got %', v_rls_cnt;
    END IF;

    SELECT (
        (SELECT pg_catalog.count(*) FROM public.analysis_reports WHERE company_id IS NULL) +
        (SELECT pg_catalog.count(*) FROM public.blocked_ips WHERE company_id IS NULL OR website_id IS NULL) +
        (SELECT pg_catalog.count(*) FROM public.firewall_audit_log WHERE company_id IS NULL OR website_id IS NULL)
    )
    INTO v_null_cnt;

    IF v_null_cnt > 0 THEN
        RAISE EXCEPTION 'Post-migration check failed: found % rows missing tenant company_id/website_id backfill', v_null_cnt;
    END IF;

    SELECT pg_catalog.count(*)
    INTO v_orphan_users
    FROM public.users u
    WHERE NOT EXISTS (
        SELECT 1 FROM public.company_memberships cm WHERE cm.user_id = u.id
    );

    IF v_orphan_users > 0 THEN
        RAISE EXCEPTION 'Post-migration check failed: found % users without a default company membership', v_orphan_users;
    END IF;

    SELECT pg_catalog.count(*)::pg_catalog.int4
    INTO v_func_cnt
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
    WHERE n.nspname = 'public'
      AND p.proname IN (
          'current_app_company_id', 'current_app_website_id', 'current_user_is_company_member',
          'current_user_can_modify_report', 'website_validate_domain',
          'auth_register_user', 'auth_register_company_and_user', 'auth_lookup_session_with_company',
          'website_create', 'website_update', 'website_issue_api_key', 'website_rotate_api_key',
          'website_revoke_api_key', 'website_list_api_keys', 'api_authenticate_website_key',
          'api_resolve_demo_website',
          'company_list_for_current_user', 'company_list_members', 'company_add_member',
          'company_update_member_role', 'company_remove_member',
          'firewall_add_blocked_ip', 'firewall_record_audit'
      )
      AND 'search_path=""' = ANY (p.proconfig)
      AND (
          (p.proname IN ('firewall_add_blocked_ip', 'firewall_record_audit') AND r.rolname = 'sec_data_owner')
          OR (p.proname NOT IN ('firewall_add_blocked_ip', 'firewall_record_audit') AND r.rolname = 'sec_auth_owner')
      );

    IF v_func_cnt != 23 THEN
        RAISE EXCEPTION 'Post-migration check failed: expected 23 hardened multi-tenant functions, verified %', v_func_cnt;
    END IF;

    IF NOT pg_catalog.has_function_privilege('sec_data_owner', 'public.current_app_company_id()', 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('sec_data_owner', 'public.current_app_website_id()', 'EXECUTE') THEN
        RAISE EXCEPTION 'Security check failed: sec_data_owner must hold EXECUTE on context helper functions';
    END IF;

    IF pg_catalog.has_table_privilege('sec_app_user', 'public.website_api_keys', 'SELECT,INSERT,UPDATE,DELETE') THEN
        RAISE EXCEPTION 'Security check failed: sec_app_user must not have direct access to public.website_api_keys';
    END IF;

    -- Verify no temporary migration-created owner memberships remain for postgres.
    -- Pre-existing Supabase administrative memberships granted by supabase_admin
    -- are separate pg_auth_members rows and must remain untouched.
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members am
        JOIN pg_catalog.pg_roles role_parent ON role_parent.oid = am.roleid
        JOIN pg_catalog.pg_roles role_member ON role_member.oid = am.member
        JOIN pg_catalog.pg_roles role_grantor ON role_grantor.oid = am.grantor
        WHERE role_member.rolname = 'postgres'
          AND role_parent.rolname IN ('sec_auth_owner', 'sec_data_owner')
          AND role_grantor.rolname != 'supabase_admin'
    ) THEN
        RAISE EXCEPTION 'Security check failed: postgres still holds temporary owner role membership';
    END IF;

    RAISE NOTICE 'Phase 6A multi-tenant PostgreSQL migration verified successfully.';
END $$;

COMMIT;
