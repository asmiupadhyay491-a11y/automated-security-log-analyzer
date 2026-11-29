-- =========================================================================
-- cleanup_supabase_migration_access.sql
-- Post-Migration Permission Cleanup for Automated Security Log Analyzer
--
-- Execution Instructions:
-- Run this script ONCE as administrator (postgres) in the Supabase SQL Editor
-- ONLY AFTER ALL of the following conditions are met:
-- 1. scripts/setup_supabase_schema.sql has been executed successfully.
-- 2. scripts/migrate_sqlite_to_supabase.py has completed with zero errors.
-- 3. All 7 application tables have been verified with exact row counts:
--    - users, analysis_reports, raw_logs, alerts, blocked_ips, firewall_audit_log, sessions.
-- 4. All 7 associated sequences have been verified as existing:
--    - users_id_seq, analysis_reports_id_seq, raw_logs_id_seq, alerts_id_seq,
--      blocked_ips_id_seq, firewall_audit_log_id_seq, sessions_id_seq.
-- 5. The six non-session sequences have been synchronized and verified:
--    - Empty tables (blocked_ips, firewall_audit_log) restart with 1 (is_called=False).
--    - Populated tables (users, reports, logs, alerts) restart with MAX(id)+1 (is_called=False).
-- 6. The sessions table contains exactly zero records (clean session policy).
-- 7. The sessions sequence (sessions_id_seq) remains at its initial value (last_value=1, is_called=False).
--
-- Purpose:
-- Revokes temporary owner-role memberships (sec_auth_owner, sec_data_owner)
-- from the administrative postgres role, enforcing strict least-privilege post-migration.
-- =========================================================================

BEGIN;

-- Revoke temporary owner-role memberships from postgres
REVOKE sec_auth_owner FROM postgres;
REVOKE sec_data_owner FROM postgres;

COMMIT;
