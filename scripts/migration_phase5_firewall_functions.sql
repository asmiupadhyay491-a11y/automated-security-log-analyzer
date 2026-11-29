-- =========================================================================
-- migration_phase5_firewall_functions.sql
-- Automated Security Log Analyzer - Phase 5 Migration
-- 
-- Purpose:
-- Adds hardened PostgreSQL SECURITY DEFINER functions owned by sec_data_owner
-- to allow the runtime application role (sec_app_user) to persist automated IP
-- blacklist entries and firewall audit logs without granting direct table
-- write (INSERT/UPDATE/DELETE) permissions on public.blocked_ips or
-- public.firewall_audit_log.
--
-- Security Controls:
-- 1. Functions are owned by sec_data_owner (the existing table/sequence owner).
-- 2. search_path is locked to '' to defeat search-path hijacking attacks.
-- 3. All types, tables, and system functions are fully qualified.
-- 4. EXECUTE is revoked from PUBLIC, anon, authenticated, and service_role.
-- 5. EXECUTE is granted exclusively to runtime role sec_app_user.
-- 6. Direct INSERT/UPDATE/DELETE on tables remains DENIED for sec_app_user.
-- 7. Deduplication & upsert prevents duplicate active records for the same IP.
-- 8. Validates all required inputs (IP address, reason, positive duration).
-- 9. Temporary schema CREATE and role membership privileges are granted
--    strictly within the transaction and revoked before commit.
--
-- Execution Instructions:
-- Run this script ONCE as administrator (postgres) in the Supabase SQL Editor.
-- The entire script is wrapped in a BEGIN ... COMMIT transaction block.
-- =========================================================================

BEGIN;

-- =========================================================================
-- 1. TEMPORARY PRIVILEGE ELEVATION FOR DEFINITION & OWNERSHIP ASSIGNMENT
-- In PostgreSQL, defining objects in schema public requires CREATE on public.
-- Furthermore, ALTER ... OWNER TO <role> requires <role> to have CREATE on
-- the object's schema. Since setup_supabase_schema.sql line 471 revoked
-- CREATE ON SCHEMA public, we temporarily grant it here and strictly revoke
-- it at the end of this transaction.
-- =========================================================================
GRANT sec_data_owner TO postgres WITH INHERIT TRUE, SET TRUE;
GRANT USAGE, CREATE ON SCHEMA public TO postgres, sec_data_owner;

-- =========================================================================
-- 2. FUNCTION: public.firewall_add_blocked_ip
-- Adds or refreshes an IP blacklist entry in public.blocked_ips.
-- Prevents duplicate records for the same IP via ON CONFLICT (ip_address).
-- =========================================================================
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
    v_clean_ip pg_catalog.text;
    v_clean_reason pg_catalog.text;
    v_severity pg_catalog.varchar(20);
    v_blocked_by pg_catalog.varchar(100);
    v_blocked_at pg_catalog.int8;
    v_expires_at pg_catalog.int8;
    v_rule_id pg_catalog.varchar(100);
    v_block_id pg_catalog.int8;
BEGIN
    -- Input Validation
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

    -- Timestamps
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

    -- Firewall Rule ID
    IF p_firewall_rule_id IS NOT NULL AND pg_catalog.btrim(p_firewall_rule_id::pg_catalog.text) != '' THEN
        v_rule_id := pg_catalog.btrim(p_firewall_rule_id::pg_catalog.text)::pg_catalog.varchar(100);
    ELSE
        v_rule_id := ('APP-BLK-' || v_clean_ip || '-' || v_blocked_at::pg_catalog.text)::pg_catalog.varchar(100);
    END IF;

    -- Upsert: Update active block duration & reason if IP already exists, preventing duplicates
    INSERT INTO public.blocked_ips (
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
    ON CONFLICT (ip_address) DO UPDATE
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

-- =========================================================================
-- 3. FUNCTION: public.firewall_record_audit
-- Records an action in public.firewall_audit_log.
-- =========================================================================
CREATE OR REPLACE FUNCTION public.firewall_record_audit(
    p_ip_address pg_catalog.varchar,
    p_action pg_catalog.varchar DEFAULT 'APP_BLOCK',
    p_status pg_catalog.varchar DEFAULT 'SUCCESS',
    p_command_executed pg_catalog.text DEFAULT '',
    p_system_response pg_catalog.text DEFAULT NULL,
    p_executed_at pg_catalog.int8 DEFAULT NULL
) RETURNS pg_catalog.int8 AS $$
DECLARE
    v_clean_ip pg_catalog.text;
    v_clean_action pg_catalog.varchar(50);
    v_clean_status pg_catalog.varchar(50);
    v_command pg_catalog.text;
    v_executed_at pg_catalog.int8;
    v_audit_id pg_catalog.int8;
BEGIN
    -- Input Validation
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
        ip_address,
        action,
        status,
        command_executed,
        system_response,
        executed_at
    ) VALUES (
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

-- =========================================================================
-- 4. OWNERSHIP ASSIGNMENT & STRICT ACCESS PRIVILEGES
-- Owned by sec_data_owner. Execution granted exclusively to sec_app_user.
-- =========================================================================
ALTER FUNCTION public.firewall_add_blocked_ip(
    pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int4, pg_catalog.varchar, pg_catalog.int8, pg_catalog.int8
) OWNER TO sec_data_owner;

ALTER FUNCTION public.firewall_record_audit(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.text, pg_catalog.int8
) OWNER TO sec_data_owner;

-- Revoke execute from public and untrusted roles
REVOKE ALL ON FUNCTION public.firewall_add_blocked_ip(
    pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int4, pg_catalog.varchar, pg_catalog.int8, pg_catalog.int8
) FROM PUBLIC, anon, authenticated, service_role;

REVOKE ALL ON FUNCTION public.firewall_record_audit(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.text, pg_catalog.int8
) FROM PUBLIC, anon, authenticated, service_role;

-- Grant execution exclusively to runtime application role sec_app_user
GRANT EXECUTE ON FUNCTION public.firewall_add_blocked_ip(
    pg_catalog.varchar, pg_catalog.text, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.int4, pg_catalog.varchar, pg_catalog.int8, pg_catalog.int8
) TO sec_app_user;

GRANT EXECUTE ON FUNCTION public.firewall_record_audit(
    pg_catalog.varchar, pg_catalog.varchar, pg_catalog.varchar, pg_catalog.text, pg_catalog.text, pg_catalog.int8
) TO sec_app_user;

-- =========================================================================
-- 5. REVOKE TEMPORARY ELEVATIONS
-- Strictly revokes CREATE on schema public and role membership,
-- restoring postgres and sec_data_owner to their least-privilege state.
-- =========================================================================
REVOKE CREATE ON SCHEMA public FROM sec_data_owner, postgres;
REVOKE sec_data_owner FROM postgres;

-- =========================================================================
-- 6. VERIFICATION PRE-CHECK
-- Verify that functions exist in schema public and have correct owner
-- =========================================================================
DO $$
DECLARE
    v_func_count INT;
BEGIN
    SELECT COUNT(*) INTO v_func_count
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON p.pronamespace = n.oid
    JOIN pg_catalog.pg_roles r ON p.proowner = r.oid
    WHERE n.nspname = 'public'
      AND p.proname IN ('firewall_add_blocked_ip', 'firewall_record_audit')
      AND r.rolname = 'sec_data_owner';

    IF v_func_count != 2 THEN
        RAISE EXCEPTION 'Verification failed: Expected 2 functions in public schema owned by sec_data_owner, found %', v_func_count;
    END IF;
    RAISE NOTICE 'Phase 5 firewall functions verified successfully. Owned by sec_data_owner.';
END $$;

COMMIT;
