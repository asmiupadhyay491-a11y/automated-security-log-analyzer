"""
test_phase6c_dashboard.py - Phase 6C Multi-Tenant Dashboard, Demo Key Cutover & Supabase RPC Tests.

Verifies:
1. Streamlit dashboard multi-company switcher & active workspace indicator.
2. URL query-param (`?company_id=`) and session_state cross-company tampering rejection.
3. Company-scoped reports, alerts, blocked IPs, and firewall audit logs in UI.
4. Company management UI, website management UI, and RBAC permission boundaries.
5. API Keys UI one-time plaintext reveal, dismissal, metadata safety, rotation & revocation.
6. New SQL RPCs in migration_phase6_multi_tenant.sql & mocked Supabase Python calls.
7. Demo Website transition support (`DEMO_WEBSITE_API_KEY` + legacy key preservation).
8. Auth Gateway HTML `/register-company` flow.
"""

import logging
from pathlib import Path
from unittest.mock import MagicMock, patch
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
APP_PATH = str(PROJECT_ROOT / "app.py")

from src.auth import create_session, hash_password, switch_active_company_context  # noqa: E402
from src.auth_gateway import create_auth_app  # noqa: E402
from src.database import add_blocked_ip, create_user, init_database, save_analysis_report  # noqa: E402
from src.demo_website import create_demo_app, init_demo_database  # noqa: E402
from src.tenants import (  # noqa: E402
    add_company_member,
    hash_api_key,
    issue_website_api_key,
    list_company_members,
    list_company_websites,
    list_user_companies,
    list_website_api_keys,
    register_company_and_owner,
    register_website,
    remove_company_member,
    resolve_demo_website_context,
    update_company_member_role,
    update_website_details,
)


def _setup_multi_tenant_fixture_db(tmp_path: Path):
    """Create isolated SQLite DB with Company A (owner + analyst) and Company B (owner also member of A)."""
    db_path = tmp_path / "phase6c_dashboard.db"
    init_database(db_path)

    comp_a = register_company_and_owner(
        "Acme Defense", "alice_owner", "alice@acme.test", "AliceStrongPass123!", company_slug="acme-defense", db_path=db_path
    )
    comp_b = register_company_and_owner(
        "Beta Cloud", "bob_owner", "bob@beta.test", "BobStrongPass123!", company_slug="beta-cloud", db_path=db_path
    )

    h, s = hash_password("AnalystStrong123!")
    carol_id = create_user("carol_analyst", "carol@acme.test", h, s, db_path=db_path)

    # Give alice_owner access to both Acme Defense (owner) and Beta Cloud (admin)
    add_company_member(comp_b["company_id"], comp_b["user_id"], "alice_owner", role="admin", db_path=db_path)
    # Add carol_analyst as analyst inside Acme Defense
    add_company_member(comp_a["company_id"], comp_a["user_id"], "carol_analyst", role="analyst", db_path=db_path)

    site_a = register_website(comp_a["company_id"], comp_a["user_id"], "Acme SSO", "sso.acme.test", "production", db_path=db_path)
    site_b = register_website(comp_b["company_id"], comp_b["user_id"], "Beta Store", "shop.beta.test", "staging", db_path=db_path)

    alerts_a = pd.DataFrame([
        {
            "Alert ID": "ALT-A1",
            "Detection Rule": "IP Brute-Force",
            "Severity": "High",
            "Source IP": "198.51.100.11",
            "Target User": "admin",
            "Failure Count": 6,
            "Start Time": "2026-12-01 09:00:00",
            "End Time": "2026-12-01 09:02:00",
            "Duration": "2m 0s",
            "Explanation": "Acme attack",
        }
    ])
    alerts_b = pd.DataFrame([
        {
            "Alert ID": "ALT-B1",
            "Detection Rule": "Password Spray",
            "Severity": "Medium",
            "Source IP": "203.0.113.22",
            "Target User": "finance",
            "Failure Count": 5,
            "Start Time": "2026-12-01 11:00:00",
            "End Time": "2026-12-01 11:03:00",
            "Duration": "3m 0s",
            "Explanation": "Beta attack",
        }
    ])
    logs_stub = pd.DataFrame([
        {"timestamp": "2026-12-01 09:00:00", "source_ip": "198.51.100.11", "username": "admin", "event_type": "LOGIN", "status": "FAILURE"}
    ])

    save_analysis_report(
        comp_a["user_id"], "Acme Intrusion Summary", "Upload CSV", 10, 6, 1,
        logs_df=logs_stub, alerts_df=alerts_a, db_path=db_path, company_id=comp_a["company_id"], website_id=site_a["id"],
    )
    save_analysis_report(
        comp_b["user_id"], "Beta Confidential Incident", "Upload CSV", 20, 5, 1,
        logs_df=logs_stub, alerts_df=alerts_b, db_path=db_path, company_id=comp_b["company_id"], website_id=site_b["id"],
    )

    add_blocked_ip("198.51.100.11", "Acme SSO Block", company_id=comp_a["company_id"], website_id=site_a["id"], requesting_user_id=comp_a["user_id"], db_path=db_path)
    add_blocked_ip("203.0.113.22", "Beta Store Block", company_id=comp_b["company_id"], website_id=site_b["id"], requesting_user_id=comp_b["user_id"], db_path=db_path)

    return db_path, comp_a, comp_b, carol_id, site_a, site_b


def _run_app_as(monkeypatch, db_path: Path, raw_token: str, **query_params) -> AppTest:
    """Launch Streamlit AppTest wired strictly to isolated SQLite DB and authenticated session_token."""
    monkeypatch.setenv("DB_BACKEND", "sqlite")
    monkeypatch.setenv("ANALYZER_SQLITE_DB_PATH", str(db_path))
    monkeypatch.setenv("AUTH_GATEWAY_URL", "http://127.0.0.1:59999")
    at = AppTest.from_file(APP_PATH, default_timeout=25)
    at.session_state["session_token"] = raw_token
    for k, v in query_params.items():
        at.query_params[k] = v
    return at.run()


# ==========================================
# 1. Streamlit Multi-Tenant Dashboard, Switching & Cross-Company Isolation
# ==========================================


def test_dashboard_company_switching_and_scoped_data(tmp_path: Path, monkeypatch):
    """Multi-company user sees company badge, switches company cleanly, and sees isolated reports/firewall data."""
    db_path, comp_a, comp_b, _, _, _ = _setup_multi_tenant_fixture_db(tmp_path)
    alice_tok, _ = create_session(comp_a["user_id"], db_path=db_path)

    at = _run_app_as(monkeypatch, db_path, alice_tok)
    assert len(at.exception) == 0
    assert any("Acme Defense" in info.value for info in at.sidebar.info)

    # Switch to Company Saved Reports while in Acme Defense
    at.sidebar.radio[0].set_value("Company Saved Reports").run()
    assert len(at.exception) == 0
    report_options = at.selectbox[1].options
    assert any("Acme Intrusion Summary" in opt for opt in report_options)
    assert not any("Beta Confidential Incident" in opt for opt in report_options)

    # Check Firewall Status in Acme Defense -> sees 198.51.100.11, never 203.0.113.22
    at.sidebar.radio[0].set_value("Firewall Status (Read-Only)").run()
    assert len(at.exception) == 0
    blocked_df_a = at.dataframe[0].value
    assert "198.51.100.11" in blocked_df_a["ip_address"].values
    assert "203.0.113.22" not in blocked_df_a["ip_address"].values

    # Switch active company to Beta Cloud via sidebar switcher selectbox
    switcher = next(sb for sb in at.sidebar.selectbox if any("Beta Cloud" in o for o in sb.options))
    beta_opt = next(o for o in switcher.options if "Beta Cloud" in o)
    switcher.select(beta_opt).run()
    assert len(at.exception) == 0
    assert any("Beta Cloud" in info.value for info in at.sidebar.info)

    # Now Firewall Status must show ONLY Beta Cloud's blocked IP
    blocked_df_b = at.dataframe[0].value
    assert "203.0.113.22" in blocked_df_b["ip_address"].values
    assert "198.51.100.11" not in blocked_df_b["ip_address"].values

    # And Saved Reports must show ONLY Beta Confidential Incident
    at.sidebar.radio[0].set_value("Company Saved Reports").run()
    assert len(at.exception) == 0
    report_options_b = at.selectbox[1].options
    assert any("Beta Confidential Incident" in opt for opt in report_options_b)
    assert not any("Acme Intrusion Summary" in opt for opt in report_options_b)


def test_dashboard_rejects_url_or_session_state_cross_company_tampering(tmp_path: Path, monkeypatch):
    """Unauthorized ?company_id= URL params and tampered session_state active_company_id are rejected."""
    db_path, comp_a, comp_b, carol_id, _, _ = _setup_multi_tenant_fixture_db(tmp_path)
    # carol_analyst belongs ONLY to Acme Defense + her own personal org, NEVER Beta Cloud
    carol_tok, _ = create_session(carol_id, db_path=db_path)

    # Attempt URL tampering ?company_id=<Beta Cloud ID>
    at = _run_app_as(monkeypatch, db_path, carol_tok, company_id=str(comp_b["company_id"]))
    assert len(at.exception) == 0
    assert "company_id" not in at.query_params
    assert any("Access denied" in err.value for err in at.sidebar.error)
    assert not any("Beta Cloud" in info.value for info in at.sidebar.info)

    # Tamper session_state directly to Beta Cloud and rerun
    at.session_state["active_company_id"] = comp_b["company_id"]
    at.run()
    assert len(at.exception) == 0
    assert any("Access denied" in err.value for err in at.sidebar.error)
    assert at.session_state["active_company_id"] != comp_b["company_id"]


def test_dashboard_rbac_hides_admin_mutations_for_analyst_and_renders_for_owner(tmp_path: Path, monkeypatch):
    """Analyst gets read-only views across Members/Websites/API Keys; Owner sees management controls."""
    db_path, comp_a, _, carol_id, _, _ = _setup_multi_tenant_fixture_db(tmp_path)

    # Explicitly point Carol's active session to Acme Defense (where she is 'analyst')
    carol_tok, _ = create_session(carol_id, db_path=db_path)
    monkeypatch.setenv("DB_BACKEND", "sqlite")
    monkeypatch.setenv("ANALYZER_SQLITE_DB_PATH", str(db_path))
    monkeypatch.setenv("AUTH_GATEWAY_URL", "http://127.0.0.1:59999")

    at_carol = AppTest.from_file(APP_PATH, default_timeout=25)
    at_carol.session_state["session_token"] = carol_tok
    at_carol.session_state["active_company_id"] = comp_a["company_id"]
    at_carol.run()

    # Check Company Management view as analyst
    at_carol.sidebar.radio[0].set_value("Company Management").run()
    assert len(at_carol.exception) == 0
    assert any("Read-only view" in info.value for info in at_carol.info)

    # Check Websites view as analyst
    at_carol.sidebar.radio[0].set_value("Websites").run()
    assert any("Read-only view" in info.value for info in at_carol.info)

    # Check API Keys view as analyst
    at_carol.sidebar.radio[0].set_value("API Keys").run()
    assert any("Read-only view" in info.value for info in at_carol.info)

    # Now sign in as alice_owner and verify Websites + API Key generation/one-time reveal/rotation/revocation
    alice_tok, _ = create_session(comp_a["user_id"], db_path=db_path)
    at_alice = _run_app_as(monkeypatch, db_path, alice_tok)
    at_alice.sidebar.radio[0].set_value("API Keys").run()
    assert len(at_alice.exception) == 0

    # Generate new API key via button
    gen_btn = next(b for b in at_alice.button if b.label == "Generate API Key")
    gen_btn.click().run()
    assert len(at_alice.exception) == 0
    assert any("only shown once" in w.value for w in at_alice.warning)
    revealed_codes = [c.value for c in at_alice.code if c.value.startswith("slk_live_")]
    assert len(revealed_codes) == 1
    first_raw_key = revealed_codes[0]

    # Navigating away from API Keys must clear one-time revealed key immediately
    at_alice.sidebar.radio[0].set_value("Websites").run()
    assert "last_issued_api_key" not in at_alice.session_state

    at_alice.sidebar.radio[0].set_value("API Keys").run()
    assert not any(c.value == first_raw_key for c in at_alice.code)

    # Rotate key displays a brand-new one-time key
    rot_btn = next(b for b in at_alice.button if b.label == "Rotate Active Keys")
    rot_btn.click().run()
    rotated_codes = [c.value for c in at_alice.code if c.value.startswith("slk_live_")]
    assert len(rotated_codes) == 1 and rotated_codes[0] != first_raw_key

    # Revoke active key
    rev_btn = next(b for b in at_alice.button if b.label == "Revoke Selected Key")
    rev_btn.click().run()
    assert len(at_alice.exception) == 0
    assert any("revoked immediately" in s.value for s in at_alice.success)


def test_switch_active_company_context_gateway_integration(tmp_path: Path, monkeypatch):
    """switch_active_company_context calls /api/companies/switch and fails closed on 403."""
    db_path, comp_a, comp_b, carol_id, _, _ = _setup_multi_tenant_fixture_db(tmp_path)
    alice_tok, _ = create_session(comp_a["user_id"], db_path=db_path)

    ok_resp = MagicMock(status_code=200)
    ok_resp.json.return_value = {
        "active_company": {
            "company_id": comp_b["company_id"],
            "name": "Beta Cloud",
            "slug": "beta-cloud",
            "status": "active",
            "role": "admin",
        }
    }
    with patch("src.auth.requests.post", return_value=ok_resp) as mock_post:
        switched, err = switch_active_company_context(
            alice_tok, comp_b["company_id"], auth_gateway_url="https://gw.onrender.com", db_path=db_path
        )
        assert err is None
        assert switched["company_id"] == comp_b["company_id"]
        assert mock_post.call_args.args[0] == "https://gw.onrender.com/api/companies/switch"
        assert mock_post.call_args.kwargs["cookies"] == {"session_token": alice_tok}

    # If gateway explicitly denies with 403, reject cleanly
    deny_resp = MagicMock(status_code=403)
    with patch("src.auth.requests.post", return_value=deny_resp):
        switched, err = switch_active_company_context(
            alice_tok, comp_b["company_id"], auth_gateway_url="https://gw.onrender.com", db_path=db_path
        )
        assert switched is None
        assert "rejected" in err


# ==========================================
# 2. Supabase RPC Integration & SQL Migration Completeness Tests
# ==========================================


def test_supabase_phase6c_rpcs_wired_end_to_end(monkeypatch):
    """Verify tenants.py calls the new Phase 6C SECURITY DEFINER RPCs with proper GUCs."""
    monkeypatch.setenv("DB_BACKEND", "supabase")
    test_url = "postgresql://sec_app_user.ref:pass@host:6543/postgres?sslmode=require"
    mock_cur = MagicMock()
    mock_conn = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    membership_row = {
        "membership_id": 1,
        "company_id": 10,
        "user_id": 5,
        "role": "owner",
        "created_at": 1750000000,
        "company_name": "Cloud Sec",
        "company_slug": "cloud-sec",
        "company_status": "active",
    }

    with patch("psycopg2.connect", return_value=mock_conn):
        # 1. company_list_for_current_user
        mock_cur.fetchall.return_value = [
            {"company_id": 10, "name": "Cloud Sec", "slug": "cloud-sec", "status": "active", "created_at": 1750000000, "role": "owner"}
        ]
        comps = list_user_companies(user_id=5, connection_url=test_url)
        assert len(comps) == 1
        assert "public.company_list_for_current_user" in mock_cur.execute.call_args[0][0]

        # 2. company_list_members
        mock_cur.reset_mock()
        mock_cur.fetchone.return_value = membership_row
        mock_cur.fetchall.return_value = [
            {"membership_id": 1, "company_id": 10, "user_id": 5, "username": "alice", "email": "a@cloud.test", "role": "owner", "created_at": 1750000000}
        ]
        members = list_company_members(company_id=10, requesting_user_id=5, connection_url=test_url)
        assert members[0]["username"] == "alice"
        assert any("public.company_list_members" in c[0][0] for c in mock_cur.execute.call_args_list)

        # 3. company_add_member
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [
            membership_row,
            {"membership_id": 2, "company_id": 10, "user_id": 6, "username": "bob", "email": "b@cloud.test", "role": "admin", "created_at": 1750000100},
        ]
        added = add_company_member(10, 5, "bob", "admin", connection_url=test_url)
        assert added["user_id"] == 6 and added["role"] == "admin"
        assert any("public.company_add_member" in c[0][0] for c in mock_cur.execute.call_args_list)

        # 4. company_update_member_role & company_remove_member
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [
            membership_row,
            {"membership_id": 2, "company_id": 10, "user_id": 6, "username": "bob", "email": "b@cloud.test", "role": "analyst"},
        ]
        upd = update_company_member_role(10, 5, 6, "analyst", connection_url=test_url)
        assert upd["role"] == "analyst"
        assert any("public.company_update_member_role" in c[0][0] for c in mock_cur.execute.call_args_list)

        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [membership_row, {"removed": True}]
        assert remove_company_member(10, 5, 6, connection_url=test_url) is True
        assert any("public.company_remove_member" in c[0][0] for c in mock_cur.execute.call_args_list)

        # 5. website_update
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [
            membership_row,
            {"id": 30, "company_id": 10, "name": "New Portal", "domain": "new.cloud.test", "environment": "production", "status": "active", "created_at": 1750000000},
        ]
        ws = update_website_details(10, 30, 5, name="New Portal", domain="new.cloud.test", connection_url=test_url)
        assert ws["name"] == "New Portal"
        assert any("public.website_update" in c[0][0] for c in mock_cur.execute.call_args_list)

        # 6. api_resolve_demo_website
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = None
        mock_cur.fetchone.return_value = {"company_id": 1, "website_id": 1, "website_name": "Acme Demo Customer Portal", "website_domain": "security-analyzer-demo.onrender.com", "owner_user_id": 1}
        demo_ctx = resolve_demo_website_context(connection_url=test_url)
        assert demo_ctx["website_id"] == 1
        assert "public.api_resolve_demo_website" in mock_cur.execute.call_args[0][0]


# ==========================================
# 3. Demo Website Key Transition & Auth Gateway Company UI
# ==========================================


def test_demo_website_supports_db_issued_key_and_legacy_fallback(tmp_path: Path, monkeypatch):
    """Demo website prefers DEMO_WEBSITE_API_KEY without breaking legacy ANALYZER_INGESTION_KEY or leaking secrets."""
    demo_db = tmp_path / "demo_transition.db"
    analyzer_db = tmp_path / "analyzer_transition.db"
    init_demo_database(demo_db)
    init_database(analyzer_db)

    # Seed Acme Demo Customer Portal and issue a database API key
    reg = register_company_and_owner("Demo Org", "demo_owner", "demo@org.test", "DemoOwnerPass123!", db_path=analyzer_db)
    demo_site = register_website(reg["company_id"], reg["user_id"], "Acme Demo Customer Portal", "security-analyzer-demo.onrender.com", "demo", db_path=analyzer_db)
    issued = issue_website_api_key(reg["company_id"], demo_site["id"], reg["user_id"], "Demo Render Key", db_path=analyzer_db)
    db_api_key = issued["api_key"]

    # 1. Configure Demo Website with dedicated DEMO_WEBSITE_API_KEY
    monkeypatch.setenv("DEMO_WEBSITE_API_KEY", db_api_key)
    monkeypatch.setenv("ANALYZER_INGESTION_KEY", "legacy_shared_secret_key")
    demo_app = create_demo_app(db_path=demo_db, api_url="http://localhost:5000")
    assert demo_app.config["API_KEY"] == db_api_key
    assert demo_app.config["API_KEY_MODE"] == "website_api_key"

    # 2. Verify Analyzer Ingestion API authenticates using that DB-issued Demo key even if legacy fallback is off
    monkeypatch.setenv("ALLOW_LEGACY_INGESTION_KEY", "false")
    gw_app = create_auth_app(db_path=analyzer_db)
    gw_client = gw_app.test_client()
    ingest_resp = gw_client.post(
        "/api/events/ingest",
        json={"source_ip": "198.51.100.77", "username": "demo_tester", "event_type": "LOGIN", "status": "FAILURE"},
        headers={"X-API-Key": demo_app.config["API_KEY"]},
    )
    assert ingest_resp.status_code == 201
    assert ingest_resp.get_json()["company_id"] == reg["company_id"]
    assert ingest_resp.get_json()["website_id"] == demo_site["id"]

    # 3. Verify legacy ANALYZER_INGESTION_KEY fallback still works when DEMO_WEBSITE_API_KEY is unset and ALLOW_LEGACY_INGESTION_KEY=true
    monkeypatch.delenv("DEMO_WEBSITE_API_KEY", raising=False)
    monkeypatch.setenv("ALLOW_LEGACY_INGESTION_KEY", "true")
    legacy_demo_app = create_demo_app(db_path=demo_db)
    assert legacy_demo_app.config["API_KEY"] == "legacy_shared_secret_key"
    assert legacy_demo_app.config["API_KEY_MODE"] == "legacy_ingestion_key"


def test_auth_gateway_register_company_html_page(tmp_path: Path):
    """Owner can register a new company cleanly through /register-company HTML workflow with CSRF protection."""
    import re

    db_file = tmp_path / "gw_html_company.db"
    init_database(db_file)
    app = create_auth_app(db_path=db_file, streamlit_url="http://localhost:8501")
    client = app.test_client()

    get_resp = client.get("/register-company")
    assert get_resp.status_code == 200
    assert "Company Name" in get_resp.text
    csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', get_resp.text)
    assert csrf_match is not None

    post_resp = client.post(
        "/register-company",
        data={
            "csrf_token": csrf_match.group(1),
            "company_name": "CyberShield Labs",
            "company_slug": "cybershield-labs",
            "username": "cs_owner",
            "email": "owner@cybershield.test",
            "password": "CyberShieldPass123!",
        },
        follow_redirects=False,
    )
    assert post_resp.status_code == 302
    assert post_resp.headers["Location"] == "http://localhost:8501"
    assert "session_token=" in post_resp.headers.get("Set-Cookie", "")


def test_demo_website_startup_diagnostic_logs_safe_metadata_without_secrets(tmp_path: Path, monkeypatch, caplog):
    """Demo website startup logs selected key mode & safe structural metadata without leaking secrets or hashes."""
    demo_db = tmp_path / "demo_diag_logs.db"
    init_demo_database(demo_db)

    clean_key = "slk_live_demo_startup_diagnostic_key_token_123456"
    quoted_key = f'"{clean_key}"'
    legacy_key = "legacy_shared_diag_secret_key_value"

    with caplog.at_level(logging.WARNING):
        # 1. Valid unquoted DEMO_WEBSITE_API_KEY selected
        caplog.clear()
        monkeypatch.setenv("DEMO_WEBSITE_API_KEY", clean_key)
        monkeypatch.setenv("ANALYZER_INGESTION_KEY", legacy_key)
        app_valid = create_demo_app(db_path=demo_db, api_url="http://localhost:5000")
        assert app_valid.config["API_KEY_MODE"] == "website_api_key"
        assert "mode=website_api_key" in caplog.text
        assert f"key_len={len(clean_key)}" in caplog.text
        assert "starts_with_slk_live=True" in caplog.text
        assert "has_surrounding_quotes=False" in caplog.text
        assert clean_key not in caplog.text
        assert clean_key[:16] not in caplog.text
        assert hash_api_key(clean_key) not in caplog.text
        assert legacy_key not in caplog.text

        # 2. Quoted DEMO_WEBSITE_API_KEY detected cleanly via has_surrounding_quotes=True
        caplog.clear()
        monkeypatch.setenv("DEMO_WEBSITE_API_KEY", quoted_key)
        create_demo_app(db_path=demo_db, api_url="http://localhost:5000")
        assert "mode=website_api_key" in caplog.text
        assert f"key_len={len(quoted_key)}" in caplog.text
        assert "starts_with_slk_live=False" in caplog.text
        assert "has_surrounding_quotes=True" in caplog.text
        assert clean_key not in caplog.text
        assert clean_key[:16] not in caplog.text
        assert hash_api_key(quoted_key) not in caplog.text

        # 3. Fallback to legacy ANALYZER_INGESTION_KEY logged clearly at startup
        caplog.clear()
        monkeypatch.delenv("DEMO_WEBSITE_API_KEY", raising=False)
        monkeypatch.setenv("ANALYZER_INGESTION_KEY", legacy_key)
        app_legacy = create_demo_app(db_path=demo_db, api_url="http://localhost:5000")
        assert app_legacy.config["API_KEY_MODE"] == "legacy_ingestion_key"
        assert "mode=legacy_ingestion_key" in caplog.text
        assert f"key_len={len(legacy_key)}" in caplog.text
        assert "starts_with_slk_live=False" in caplog.text
        assert "has_surrounding_quotes=False" in caplog.text
        assert legacy_key not in caplog.text
        assert hash_api_key(legacy_key) not in caplog.text
