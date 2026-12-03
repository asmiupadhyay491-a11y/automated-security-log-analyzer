"""
test_phase6b_multi_tenant_backend.py - Unit & Integration Tests for Phase 6B:
Multi-Tenant Backend, Company Management, Websites, API Key Lifecycle,
Tenant-Scoped Ingestion, Failure Detection, and Auth Context Switching.

Tests both:
- Full offline end-to-end persistence & HTTP workflows via SQLite.
- PostgreSQL / Supabase Phase 6A RPC invocations and transaction-local GUCs via mocks.
"""

import logging
from pathlib import Path
import sqlite3
from unittest.mock import MagicMock, patch
import pytest

from src.auth import hash_password, validate_session
from src.auth_gateway import create_auth_app
from src.database import (
    create_user,
    get_blocked_ips,
    get_db_connection,
    get_firewall_audit_logs,
    get_pg_connection,
    get_report_details,
    get_user_reports,
    init_database,
    is_ip_blacklisted,
    record_auth_event,
    save_analysis_report,
)
from src.detector import LiveFailureDetector
from src.tenants import (
    add_company_member,
    authenticate_website_api_key,
    get_website_for_company,
    hash_api_key,
    issue_website_api_key,
    list_company_members,
    list_company_websites,
    list_user_companies,
    list_website_api_keys,
    register_company_and_owner,
    register_website,
    remove_company_member,
    revoke_website_api_key,
    rotate_website_api_key,
    set_website_status,
    update_company_member_role,
    update_website_details,
)


@pytest.fixture
def tenant_app(tmp_path: Path):
    """Create isolated Flask Auth + Ingestion app backed by temporary SQLite DB."""
    db_file = tmp_path / "phase6b_gateway.db"
    init_database(db_file)
    app = create_auth_app(db_path=db_file, streamlit_url="http://localhost:8501")
    app.config["TESTING"] = True
    return app, db_file


# ==========================================
# 1. Company Registration, Memberships & Roles
# ==========================================


def test_company_registration_and_owner_provisioning(tenant_app):
    """Registering a new company creates the company, owner user, session, and membership."""
    app, db_file = tenant_app
    client = app.test_client()

    resp = client.post(
        "/api/companies/register",
        json={
            "company_name": "Acme Defense Corp",
            "company_slug": "acme-defense",
            "username": "acme_owner",
            "email": "owner@acmedefense.io",
            "password": "StrongOwnerPass123!",
        },
    )
    assert resp.status_code == 201
    data = resp.get_json()
    assert data["status"] == "success"
    assert data["user"]["username"] == "acme_owner"
    assert data["user"]["company_role"] == "owner"
    assert data["company"]["slug"] == "acme-defense"
    assert data["company"]["role"] == "owner"

    # Cookie must grant immediate /api/session + /api/companies access
    session_resp = client.get("/api/session")
    assert session_resp.status_code == 200
    sjson = session_resp.get_json()
    assert sjson["active_company"]["slug"] == "acme-defense"
    assert len(sjson["memberships"]) == 1

    # Duplicate slug rejected with 409
    dup_resp = client.post(
        "/api/companies/register",
        json={
            "company_name": "Acme Copy",
            "company_slug": "acme-defense",
            "username": "other_owner",
            "email": "other@copy.io",
            "password": "StrongOwnerPass123!",
        },
    )
    assert dup_resp.status_code == 409


def test_company_membership_role_permissions_and_owner_protection(tmp_path: Path):
    """Verify owner/admin/analyst permissions, privilege escalation guard, and last-owner guard."""
    db_file = tmp_path / "members_rbac.db"
    init_database(db_file)

    acme = register_company_and_owner(
        "Acme Security", "acme_owner", "owner@acme.test", "StrongPass12345!", db_path=db_file
    )
    comp_id = acme["company_id"]
    owner_id = acme["user_id"]

    # Create two additional analyst accounts
    h, s = hash_password("MemberPass1234!")
    admin_uid = create_user("acme_admin", "admin@acme.test", h, s, db_path=db_file)
    analyst_uid = create_user("acme_analyst", "analyst@acme.test", h, s, db_path=db_file)
    outsider_uid = create_user("outsider_user", "outsider@evil.test", h, s, db_path=db_file)

    # Owner adds admin & analyst
    add_company_member(comp_id, owner_id, "acme_admin", role="admin", db_path=db_file)
    add_company_member(comp_id, owner_id, "analyst@acme.test", role="analyst", db_path=db_file)

    members = list_company_members(comp_id, analyst_uid, db_path=db_file)
    assert len(members) == 3
    for m in members:
        assert "password_hash" not in m
        assert "salt" not in m

    # Analyst cannot add members or register websites
    with pytest.raises(PermissionError):
        add_company_member(comp_id, analyst_uid, "outsider_user", role="analyst", db_path=db_file)

    # Admin cannot promote self or another user to owner (privilege escalation blocked)
    with pytest.raises(PermissionError, match="Only a company owner"):
        add_company_member(comp_id, admin_uid, "outsider_user", role="owner", db_path=db_file)
    with pytest.raises(PermissionError, match="Only a company owner"):
        update_company_member_role(comp_id, admin_uid, analyst_uid, "owner", db_path=db_file)

    # Admin cannot remove or demote owner
    with pytest.raises(PermissionError, match="Only a company owner"):
        remove_company_member(comp_id, admin_uid, owner_id, db_path=db_file)

    # Last owner cannot be removed or demoted even by themselves
    with pytest.raises(ValueError, match="last remaining owner"):
        remove_company_member(comp_id, owner_id, owner_id, db_path=db_file)
    with pytest.raises(ValueError, match="at least one owner"):
        update_company_member_role(comp_id, owner_id, owner_id, "admin", db_path=db_file)

    # Outsider cannot read member list
    with pytest.raises(PermissionError):
        list_company_members(comp_id, outsider_uid, db_path=db_file)


def test_company_switching_is_validated_server_side(tenant_app):
    """Logged-in user belonging to 2 companies can switch only to permitted memberships."""
    app, db_file = tenant_app
    acme = register_company_and_owner(
        "Acme One", "multi_user", "multi@acme.test", "MultiPass12345!", company_slug="acme-one", db_path=db_file
    )
    beta = register_company_and_owner(
        "Beta Two", "beta_owner", "beta@beta.test", "BetaPass12345!", company_slug="beta-two", db_path=db_file
    )
    gamma = register_company_and_owner(
        "Gamma Private", "gamma_owner", "gamma@gamma.test", "GammaPass12345!", company_slug="gamma-priv", db_path=db_file
    )

    # Add multi_user as admin in Beta Two, NOT in Gamma Private
    add_company_member(beta["company_id"], beta["user_id"], "multi_user", role="admin", db_path=db_file)

    client = app.test_client()
    login_resp = client.post("/login", json={"username": "multi_user", "password": "MultiPass12345!"})
    assert login_resp.status_code == 200
    assert len(login_resp.get_json()["memberships"]) == 2

    # Switch to Beta Two succeeds
    switch_ok = client.post("/api/companies/switch", json={"company_id": beta["company_id"]})
    assert switch_ok.status_code == 200
    assert switch_ok.get_json()["active_company"]["slug"] == "beta-two"
    assert switch_ok.get_json()["active_company"]["role"] == "admin"

    # Subsequent /api/session reflects switched company
    sess = client.get("/api/session").get_json()
    assert sess["active_company"]["company_id"] == beta["company_id"]
    assert sess["user"]["company_id"] == beta["company_id"]

    # Switch to Gamma Private (not a member) is denied with 403
    switch_denied = client.post("/api/companies/switch", json={"company_id": gamma["company_id"]})
    assert switch_denied.status_code == 403

    # Tampered active_company_ctx cookie cannot elevate into Gamma Private
    client.set_cookie("active_company_ctx", f"forged.tampered.{gamma['company_id']}")
    sess_after_tamper = client.get("/api/session").get_json()
    assert sess_after_tamper["active_company"]["company_id"] != gamma["company_id"]


# ==========================================
# 2. Website Management & Ownership Isolation
# ==========================================


def test_website_lifecycle_validation_and_cross_company_isolation(tenant_app):
    """Websites validate domain/environment, toggle active status, and prevent cross-company assignment."""
    app, db_file = tenant_app
    client_a = app.test_client()
    client_b = app.test_client()

    reg_a = client_a.post(
        "/api/companies/register",
        json={
            "company_name": "Alpha Corp",
            "username": "alpha_admin",
            "email": "alpha@corp.test",
            "password": "AlphaPass12345!",
        },
    ).get_json()
    reg_b = client_b.post(
        "/api/companies/register",
        json={
            "company_name": "Omega Corp",
            "username": "omega_admin",
            "email": "omega@corp.test",
            "password": "OmegaPass12345!",
        },
    ).get_json()

    # Invalid domain/environment rejected
    bad_domain = client_a.post(
        "/api/websites",
        json={"name": "Bad Site", "domain": "https://evil.com/path", "environment": "production"},
    )
    assert bad_domain.status_code == 400

    bad_env = client_a.post(
        "/api/websites",
        json={"name": "Bad Env", "domain": "portal.alpha.test", "environment": "local_dev"},
    )
    assert bad_env.status_code == 400

    # Valid website registered under Alpha Corp
    ok_site = client_a.post(
        "/api/websites",
        json={"name": "Alpha Customer Portal", "domain": "auth.alpha.test", "environment": "production"},
    )
    assert ok_site.status_code == 201
    site_a_id = ok_site.get_json()["website"]["id"]

    # Alpha cannot assign its website to Omega Corp
    reassign_resp = client_a.patch(
        f"/api/websites/{site_a_id}",
        json={"company_id": reg_b["company"]["company_id"], "name": "Hijacked"},
    )
    assert reassign_resp.status_code == 403

    # Omega cannot list, inspect, update, or deactivate Alpha's website
    assert client_b.get(f"/api/websites?company_id={reg_a['company']['company_id']}").status_code == 403
    assert client_b.get(f"/api/websites/{site_a_id}").status_code == 404
    assert client_b.patch(f"/api/websites/{site_a_id}", json={"name": "Pwned"}).status_code == 404
    assert client_b.post(f"/api/websites/{site_a_id}/deactivate").status_code == 404

    # Alpha updates and toggles website status
    upd = client_a.patch(
        f"/api/websites/{site_a_id}",
        json={"name": "Alpha SSO Portal", "environment": "staging"},
    )
    assert upd.status_code == 200
    assert upd.get_json()["website"]["name"] == "Alpha SSO Portal"
    assert upd.get_json()["website"]["environment"] == "staging"

    deact = client_a.post(f"/api/websites/{site_a_id}/deactivate")
    assert deact.status_code == 200
    assert deact.get_json()["website"]["status"] == "disabled"

    act = client_a.post(f"/api/websites/{site_a_id}/activate")
    assert act.status_code == 200
    assert act.get_json()["website"]["status"] == "active"


# ==========================================
# 3. API Key Lifecycle & One-Time Secret Reveal
# ==========================================


def test_api_key_generation_hash_storage_rotation_and_revocation(tenant_app):
    """Verify secure API key hashing, one-time reveal, metadata projection, rotation, and revocation."""
    app, db_file = tenant_app
    client = app.test_client()

    client.post(
        "/api/companies/register",
        json={
            "company_name": "KeyVault Inc",
            "username": "kv_owner",
            "email": "kv@keyvault.test",
            "password": "KeyVaultPass123!",
        },
    )
    site_id = client.post(
        "/api/websites",
        json={"name": "KV Login", "domain": "login.kv.test", "environment": "production"},
    ).get_json()["website"]["id"]

    # 1. Issue first key: plaintext returned ONCE
    issue_resp = client.post(f"/api/websites/{site_id}/api-keys", json={"label": "Primary Key"})
    assert issue_resp.status_code == 201
    assert "no-store" in issue_resp.headers.get("Cache-Control", "")
    rec1 = issue_resp.get_json()["api_key_record"]
    raw_key_1 = rec1["api_key"]
    key_id_1 = rec1["key_id"]
    assert raw_key_1.startswith("slk_live_")
    assert rec1["key_prefix"] == raw_key_1[:16]

    # DB must hold only SHA-256 hash, never raw key
    with get_db_connection(db_file) as conn:
        db_row = conn.execute("SELECT key_hash, key_prefix FROM website_api_keys WHERE id = ?;", (key_id_1,)).fetchone()
        assert db_row["key_hash"] == hash_api_key(raw_key_1)
        assert db_row["key_hash"] != raw_key_1

    # 2. Metadata listing NEVER includes key_hash or api_key
    list_resp = client.get(f"/api/websites/{site_id}/api-keys")
    assert list_resp.status_code == 200
    listed = list_resp.get_json()["api_keys"]
    assert len(listed) == 1
    assert "key_hash" not in listed[0]
    assert "api_key" not in listed[0]
    assert raw_key_1 not in list_resp.text

    # 3. Valid key authenticates cleanly & updates last_used_at
    auth_ok = authenticate_website_api_key(raw_key_1, db_path=db_file)
    assert auth_ok is not None
    assert auth_ok["website_id"] == site_id

    # 4. Rotation revokes raw_key_1 and returns new raw_key_2
    rot_resp = client.post(f"/api/websites/{site_id}/api-keys/rotate", json={"label": "Rotated Prod"})
    assert rot_resp.status_code == 201
    raw_key_2 = rot_resp.get_json()["api_key_record"]["api_key"]
    key_id_2 = rot_resp.get_json()["api_key_record"]["key_id"]
    assert raw_key_2 != raw_key_1

    assert authenticate_website_api_key(raw_key_1, db_path=db_file) is None
    assert authenticate_website_api_key(raw_key_2, db_path=db_file) is not None

    # 5. Revoking raw_key_2 invalidates it immediately
    rev_resp = client.post(f"/api/api-keys/{key_id_2}/revoke")
    assert rev_resp.status_code == 200
    assert authenticate_website_api_key(raw_key_2, db_path=db_file) is None

    # 6. Issuing on disabled website fails; existing key on disabled website also rejected
    k3_raw = client.post(f"/api/websites/{site_id}/api-keys", json={"label": "K3"}).get_json()["api_key_record"]["api_key"]
    assert authenticate_website_api_key(k3_raw, db_path=db_file) is not None
    client.post(f"/api/websites/{site_id}/deactivate")
    assert authenticate_website_api_key(k3_raw, db_path=db_file) is None
    assert client.post(f"/api/websites/{site_id}/api-keys", json={"label": "Blocked"}).status_code == 403


# ==========================================
# 4. Multi-Tenant Ingestion, Cross-Tenant Isolation & Per-Website IP Blocking
# ==========================================


def test_ingestion_resolves_server_tenant_ignores_client_ids_and_isolates_ip_blocks(tmp_path: Path, monkeypatch):
    """
    End-to-end multi-tenant ingestion test:
    - Company A Website 1 and Company B Website 2 ingest events with distinct API keys.
    - Client-supplied spoofed company_id / website_id in JSON body are ignored.
    - Invalid/revoked keys are rejected cleanly with 401.
    - 5 failed LOGIN attempts from 203.0.113.10 within 5 minutes block the IP ONLY on Website 1 (60m duration),
      leaving Company B Website 2 clean & independent.
    - Company A cannot view Company B's reports or blocked IPs.
    """
    monkeypatch.setenv("ALLOW_LEGACY_INGESTION_KEY", "false")
    db_file = tmp_path / "mt_e2e.db"
    init_database(db_file)

    comp_a = register_company_and_owner("Tenant A", "alice_a", "a@tenant-a.test", "TenantAPass123!", db_path=db_file)
    comp_b = register_company_and_owner("Tenant B", "bob_b", "b@tenant-b.test", "TenantBPass123!", db_path=db_file)

    site_a = register_website(comp_a["company_id"], comp_a["user_id"], "Site A", "a.site.test", db_path=db_file)
    site_b = register_website(comp_b["company_id"], comp_b["user_id"], "Site B", "b.site.test", db_path=db_file)

    key_a = issue_website_api_key(comp_a["company_id"], site_a["id"], comp_a["user_id"], "Key A", db_path=db_file)
    key_b = issue_website_api_key(comp_b["company_id"], site_b["id"], comp_b["user_id"], "Key B", db_path=db_file)

    app = create_auth_app(db_path=db_file)
    app.config["TESTING"] = True
    client = app.test_client()

    shared_attacker_ip = "203.0.113.10"

    # Spoofed client company_id / website_id pointing at Company B while authenticating with Key A
    for i in range(4):
        resp = client.post(
            "/api/events/ingest",
            json={
                "timestamp": f"2026-12-01 10:00:0{i}",
                "source_ip": shared_attacker_ip,
                "username": "target_user",
                "event_type": "LOGIN",
                "status": "FAILURE",
                "company_id": comp_b["company_id"],
                "website_id": site_b["id"],
                "user_id": comp_b["user_id"],
            },
            headers={"X-API-Key": key_a["api_key"]},
        )
        assert resp.status_code == 201
        rjson = resp.get_json()
        assert rjson["company_id"] == comp_a["company_id"]
        assert rjson["website_id"] == site_a["id"]
        assert rjson["blacklisted"] is False

    # 3 failures from same IP on Company B Website 2 must stay independent (3/5)
    for i in range(3):
        resp_b = client.post(
            "/api/events/ingest",
            json={
                "timestamp": f"2026-12-01 10:01:0{i}",
                "source_ip": shared_attacker_ip,
                "username": "victim_b",
                "event_type": "LOGIN",
                "status": "FAILURE",
            },
            headers={"X-API-Key": key_b["api_key"]},
        )
        assert resp_b.status_code == 201
        assert resp_b.get_json()["company_id"] == comp_b["company_id"]
        assert resp_b.get_json()["blacklisted"] is False

    # 5th failure on Website 1 triggers 60-minute block strictly on Website 1
    fifth_a = client.post(
        "/api/events/ingest",
        json={
            "timestamp": "2026-12-01 10:02:00",
            "source_ip": shared_attacker_ip,
            "username": "target_user",
            "event_type": "LOGIN",
            "status": "FAILURE",
        },
        headers={"X-API-Key": key_a["api_key"]},
    )
    assert fifth_a.status_code == 201
    assert fifth_a.get_json()["blacklisted"] is True

    # Blacklist check under Key A -> blocked=True (duration=60); under Key B -> blocked=False!
    chk_a = client.get(f"/api/blacklist/check?ip={shared_attacker_ip}", headers={"X-API-Key": key_a["api_key"]})
    assert chk_a.status_code == 200
    assert chk_a.get_json()["blocked"] is True
    assert chk_a.get_json()["details"]["duration_minutes"] == 60
    assert chk_a.get_json()["details"]["website_id"] == site_a["id"]
    assert chk_a.get_json()["details"]["company_id"] == comp_a["company_id"]

    # Even passing ?website_id=<site_a> as query param under Key B must be ignored -> blocked=False!
    chk_b = client.get(
        f"/api/blacklist/check?ip={shared_attacker_ip}&website_id={site_a['id']}&company_id={comp_a['company_id']}",
        headers={"X-API-Key": key_b["api_key"]},
    )
    assert chk_b.status_code == 200
    assert chk_b.get_json()["blocked"] is False
    assert chk_b.get_json()["website_id"] == site_b["id"]

    # Two more failures on Website 2 bring Website 2 independently to 5/5 -> blocked on Website 2 too
    for i in (3, 4):
        resp_b2 = client.post(
            "/api/events/ingest",
            json={
                "timestamp": f"2026-12-01 10:02:1{i}",
                "source_ip": shared_attacker_ip,
                "username": "victim_b",
                "event_type": "LOGIN",
                "status": "FAILURE",
            },
            headers={"X-API-Key": key_b["api_key"]},
        )
    assert resp_b2.get_json()["blacklisted"] is True
    assert len(get_blocked_ips(company_id=comp_a["company_id"], db_path=db_file)) == 1
    assert len(get_blocked_ips(company_id=comp_b["company_id"], db_path=db_file)) == 1
    assert len(get_firewall_audit_logs(company_id=comp_a["company_id"], db_path=db_file)) == 1
    assert len(get_firewall_audit_logs(company_id=comp_b["company_id"], db_path=db_file)) == 1

    # Cross-company report isolation
    reports_a = get_user_reports(comp_a["user_id"], company_id=comp_a["company_id"], db_path=db_file)
    reports_b = get_user_reports(comp_b["user_id"], company_id=comp_b["company_id"], db_path=db_file)
    assert len(reports_a) == 1 and reports_a[0]["website_id"] == site_a["id"]
    assert len(reports_b) == 1 and reports_b[0]["website_id"] == site_b["id"]
    with pytest.raises(PermissionError):
        get_report_details(reports_b[0]["id"], comp_a["user_id"], company_id=comp_a["company_id"], db_path=db_file)

    # Revoked or bogus API key rejected with 401 cleanly
    revoke_website_api_key(comp_a["company_id"], key_a["key_id"], comp_a["user_id"], db_path=db_file)
    revoked_resp = client.post(
        "/api/events/ingest",
        json={"source_ip": "198.51.100.7", "username": "x", "status": "FAILURE"},
        headers={"X-API-Key": key_a["api_key"]},
    )
    assert revoked_resp.status_code == 401
    bad_resp = client.post(
        "/api/events/ingest",
        json={"source_ip": "198.51.100.7", "username": "x", "status": "FAILURE"},
        headers={"X-API-Key": "slk_live_invalid_token_value"},
    )
    assert bad_resp.status_code == 401


def test_detector_keys_failure_counters_by_website_and_ip(tmp_path: Path):
    """Unit test confirming LiveFailureDetector isolates (website_id, IP) sliding-window counts."""
    db_file = tmp_path / "detector_mt.db"
    init_database(db_file)
    comp = register_company_and_owner("Det Co", "det_owner", "det@co.test", "DetectorPass123!", db_path=db_file)
    w1 = register_website(comp["company_id"], comp["user_id"], "W1", "w1.co.test", db_path=db_file)
    w2 = register_website(comp["company_id"], comp["user_id"], "W2", "w2.co.test", db_path=db_file)

    detector = LiveFailureDetector(failure_threshold=5, window_seconds=300, blacklist_duration_minutes=60)
    t0 = 1_750_000_000.0
    ip = "198.51.100.44"

    # 4 failures on w1 + 4 failures on w2 must NOT combine to trigger a block
    for i in range(4):
        b1, _, _ = detector.record_and_evaluate(ip, "LOGIN", "FAILURE", timestamp=t0 + i, db_path=db_file, requesting_user_id=comp["user_id"], company_id=comp["company_id"], website_id=w1["id"])
        b2, _, _ = detector.record_and_evaluate(ip, "LOGIN", "FAILURE", timestamp=t0 + i, db_path=db_file, requesting_user_id=comp["user_id"], company_id=comp["company_id"], website_id=w2["id"])
        assert not b1 and not b2

    assert (w1["id"], ip) in detector._failures
    assert (w2["id"], ip) in detector._failures
    assert detector.get_failure_count(ip, at_time=t0 + 10, website_id=w1["id"]) == 4
    assert detector.get_failure_count(ip, at_time=t0 + 10, website_id=w2["id"]) == 4

    # 5th failure on w1 blocks only w1
    b1_5, blk_id, _ = detector.record_and_evaluate(ip, "LOGIN", "FAILURE", timestamp=t0 + 20, db_path=db_file, requesting_user_id=comp["user_id"], company_id=comp["company_id"], website_id=w1["id"])
    assert b1_5 is True and blk_id is not None
    assert is_ip_blacklisted(ip, company_id=comp["company_id"], website_id=w1["id"], db_path=db_file)[0] is True
    assert is_ip_blacklisted(ip, company_id=comp["company_id"], website_id=w2["id"], db_path=db_file)[0] is False


# ==========================================
# 5. Supabase / PostgreSQL Phase 6A RPC & GUC Alignment Tests (Mocked)
# ==========================================


def test_supabase_phase6b_rpcs_and_tenant_gucs(monkeypatch):
    """Verify Supabase backend sets company/website GUCs and calls exact Phase 6A RPC signatures."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"

    # 1. get_pg_connection sets all 3 transaction-local GUCs
    mock_cur = MagicMock()
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    with patch("psycopg2.connect", return_value=mock_conn):
        with get_pg_connection(user_id=10, company_id=20, website_id=30, connection_url=test_url):
            pass

    guc_calls = [c[0] for c in mock_cur.execute.call_args_list]
    assert guc_calls[0] == ("SELECT set_config('app.current_user_id', %s, true);", ("10",))
    assert guc_calls[1] == ("SELECT set_config('app.current_company_id', %s, true);", ("20",))
    assert guc_calls[2] == ("SELECT set_config('app.current_website_id', %s, true);", ("30",))

    # 2. auth_lookup_session_with_company in validate_session
    mock_cur.reset_mock()
    mock_cur.fetchone.return_value = {
        "user_id": 10,
        "username": "cloud_owner",
        "email": "o@cloud.test",
        "role": "analyst",
        "expires_at": 1_900_000_000,
        "company_id": 20,
        "company_name": "Cloud Co",
        "company_slug": "cloud-co",
        "company_role": "owner",
    }
    with patch("psycopg2.connect", return_value=mock_conn):
        sess = validate_session("raw_tok_123", connection_url=test_url)
    assert sess["company_id"] == 20
    assert sess["company_role"] == "owner"
    assert "public.auth_lookup_session_with_company" in mock_cur.execute.call_args[0][0]

    # 3. auth_register_company_and_user
    mock_cur.reset_mock()
    mock_cur.fetchone.return_value = {"user_id": 15, "company_id": 25}
    with patch("psycopg2.connect", return_value=mock_conn):
        reg = register_company_and_owner(
            "Cloud Corp", "c_owner", "co@cloud.test", "CloudPassword123!", connection_url=test_url
        )
    assert reg["user_id"] == 15 and reg["company_id"] == 25
    assert "public.auth_register_company_and_user" in mock_cur.execute.call_args[0][0]

    # 4. api_authenticate_website_key
    mock_cur.reset_mock()
    mock_cur.fetchone.return_value = {
        "company_id": 20,
        "company_name": "Cloud Co",
        "company_status": "active",
        "website_id": 30,
        "website_name": "Cloud Web",
        "website_domain": "cloud.test",
        "website_status": "active",
        "owner_user_id": 10,
        "api_key_id": 99,
    }
    with patch("psycopg2.connect", return_value=mock_conn):
        auth_res = authenticate_website_api_key("slk_live_abc", connection_url=test_url)
    assert auth_res["website_id"] == 30
    assert "public.api_authenticate_website_key" in mock_cur.execute.call_args[0][0]


def test_live_report_continues_after_owner_handover_and_analyst_delete_restricted(tmp_path: Path, monkeypatch):
    """Live stream ingestion continues under a successor owner, and analysts cannot delete teammates' reports."""
    import pandas as pd
    from src.database import delete_report

    monkeypatch.setenv("ALLOW_LEGACY_INGESTION_KEY", "false")
    db_file = tmp_path / "handover_report.db"
    init_database(db_file)

    orig = register_company_and_owner("Handover Co", "owner_orig", "orig@handover.test", "HandoverPass123!", db_path=db_file)
    h, s = hash_password("MemberPass1234!")
    new_owner_id = create_user("owner_next", "next@handover.test", h, s, db_path=db_file)
    analyst_id = create_user("plain_analyst", "analyst@handover.test", h, s, db_path=db_file)

    add_company_member(orig["company_id"], orig["user_id"], "owner_next", role="owner", db_path=db_file)
    add_company_member(orig["company_id"], orig["user_id"], "plain_analyst", role="analyst", db_path=db_file)

    site = register_website(orig["company_id"], orig["user_id"], "Handover Site", "handover.test", db_path=db_file)
    api_key = issue_website_api_key(orig["company_id"], site["id"], orig["user_id"], "Main Key", db_path=db_file)["api_key"]

    app = create_auth_app(db_path=db_file)
    client = app.test_client()

    # Event 1 recorded under original owner
    assert (
        client.post(
            "/api/events/ingest",
            json={"source_ip": "198.51.100.31", "username": "u1", "event_type": "LOGIN", "status": "FAILURE"},
            headers={"X-API-Key": api_key},
        ).status_code
        == 201
    )

    # Original owner leaves company; new owner takes over
    assert remove_company_member(orig["company_id"], new_owner_id, orig["user_id"], db_path=db_file) is True
    auth_after = authenticate_website_api_key(api_key, db_path=db_file)
    assert auth_after is not None and auth_after["owner_user_id"] == new_owner_id

    # Event 2 updates the same company live report cleanly under new owner
    assert (
        client.post(
            "/api/events/ingest",
            json={"source_ip": "198.51.100.31", "username": "u2", "event_type": "LOGIN", "status": "SUCCESS"},
            headers={"X-API-Key": api_key},
        ).status_code
        == 201
    )

    reports = get_user_reports(new_owner_id, db_path=db_file, company_id=orig["company_id"], website_id=site["id"])
    assert len(reports) == 1
    assert reports[0]["total_events"] == 2
    assert reports[0]["failed_events"] == 1

    # Ordinary analyst cannot delete the company live report (authored by owner_orig)
    rep_id = reports[0]["id"]
    assert delete_report(rep_id, analyst_id, db_path=db_file, company_id=orig["company_id"]) is False
    assert get_report_details(rep_id, new_owner_id, db_path=db_file, company_id=orig["company_id"]) is not None

    # Analyst CAN delete their own saved report; owner CAN delete any company report
    own_rep_id = save_analysis_report(
        analyst_id,
        "Analyst Own Report",
        "Upload CSV",
        1,
        0,
        0,
        logs_df=pd.DataFrame(),
        alerts_df=pd.DataFrame(),
        db_path=db_file,
        company_id=orig["company_id"],
    )
    assert delete_report(own_rep_id, analyst_id, db_path=db_file, company_id=orig["company_id"]) is True
    assert delete_report(rep_id, new_owner_id, db_path=db_file, company_id=orig["company_id"]) is True


def test_ingestion_logs_x_api_key_presence_and_length_on_401_without_secrets(tmp_path: Path, monkeypatch, caplog):
    """401 ingestion failures must log X-API-Key presence & length safely without exposing keys or hashes."""
    monkeypatch.setenv("ALLOW_LEGACY_INGESTION_KEY", "false")
    db_file = tmp_path / "diag_ingest.db"
    init_database(db_file)
    app = create_auth_app(db_path=db_file)
    app.config["TESTING"] = True
    client = app.test_client()

    with caplog.at_level(logging.WARNING):
        # 1. Missing X-API-Key header on /api/blacklist/check
        caplog.clear()
        resp_missing = client.get("/api/blacklist/check?ip=198.51.100.10")
        assert resp_missing.status_code == 401
        assert "x_api_key_present=False" in caplog.text
        assert "x_api_key_len=0" in caplog.text

        # 2. Quoted/unrecognized key on /api/events/ingest
        caplog.clear()
        quoted_bad_key = '"slk_live_unrecognized_test_key_0123456789"'
        resp_bad = client.post(
            "/api/events/ingest",
            json={"source_ip": "198.51.100.10", "username": "alice", "event_type": "LOGIN", "status": "FAILURE"},
            headers={"X-API-Key": quoted_bad_key},
        )
        assert resp_bad.status_code == 401
        assert "returned 0 matching rows" in caplog.text
        assert "x_api_key_present=True" in caplog.text
        assert f"x_api_key_len={len(quoted_bad_key)}" in caplog.text
        assert "has_surrounding_quotes=True" in caplog.text
        assert "slk_live_unrecognized" not in caplog.text
        assert quoted_bad_key not in caplog.text
        assert hash_api_key(quoted_bad_key) not in caplog.text


def test_authenticate_website_api_key_distinguishes_zero_rows_from_rpc_exception(monkeypatch, caplog):
    """Supabase auth diagnostics must distinguish clean 0-row lookup from sanitized DB/RPC errors."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    monkeypatch.setenv("ALLOW_LEGACY_INGESTION_KEY", "false")
    secret_pw = "VerySecretPgPass123"
    test_pg_url = f"postgresql://sec_app_user:{secret_pw}@db.example.supabase.co:6543/postgres?sslmode=require"
    monkeypatch.setenv("DATABASE_URL", test_pg_url)

    candidate_key = "slk_live_diag_candidate_key_token_1234567890"
    candidate_hash = hash_api_key(candidate_key)

    mock_cur = MagicMock()
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    with caplog.at_level(logging.WARNING):
        # 1. Clean zero-row RPC result -> logs warning, returns None, does not log RPC error
        caplog.clear()
        mock_cur.fetchone.return_value = None
        with patch("psycopg2.connect", return_value=mock_conn):
            res = authenticate_website_api_key(candidate_key, connection_url=test_pg_url)
        assert res is None
        assert "returned 0 matching rows (backend=supabase" in caplog.text
        assert f"key_len={len(candidate_key)}" in caplog.text
        assert "starts_with_slk_live=True" in caplog.text
        assert "RPC/database error" not in caplog.text
        assert candidate_key not in caplog.text
        assert candidate_key[:16] not in caplog.text
        assert candidate_hash not in caplog.text
        assert secret_pw not in caplog.text

        # 2. RPC/database exception -> logs sanitized error, re-raises (resulting in 500 rather than 401)
        caplog.clear()
        mock_cur.execute.side_effect = RuntimeError(
            f"connection failed to postgresql://sec_app_user:{secret_pw}@db.example.supabase.co:6543/postgres"
        )
        with patch("psycopg2.connect", return_value=mock_conn):
            with pytest.raises(RuntimeError):
                authenticate_website_api_key(candidate_key, connection_url=test_pg_url)
        assert "RPC/database error (backend=supabase" in caplog.text
        assert "sec_app_user:********@" in caplog.text
        assert "returned 0 matching rows" not in caplog.text
        assert secret_pw not in caplog.text
        assert candidate_key not in caplog.text
        assert candidate_hash not in caplog.text

        # 3. Verify ingestion API returns 500 (not 401) when Supabase RPC raises
        caplog.clear()
        mock_cur.execute.side_effect = None
        mock_cur.fetchone.return_value = None
        with patch("psycopg2.connect", return_value=mock_conn):
            app = create_auth_app(db_path=None)
        mock_cur.execute.side_effect = RuntimeError(
            f"RPC timeout postgresql://sec_app_user:{secret_pw}@db.example.supabase.co:6543/postgres"
        )
        client = app.test_client()
        with patch("psycopg2.connect", return_value=mock_conn):
            err_resp = client.get("/api/blacklist/check?ip=198.51.100.10", headers={"X-API-Key": candidate_key})
        assert err_resp.status_code == 500
        assert err_resp.get_json()["error"] == "auth_error"
        assert secret_pw not in err_resp.text
        assert secret_pw not in caplog.text
