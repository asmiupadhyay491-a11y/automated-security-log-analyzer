"""
dashboard_views.py - Modular Multi-Tenant UI Sections for Streamlit Dashboard.

Provides clean, single-purpose Streamlit view helpers for:
- Server-validated active company context resolution (ignoring untrusted URL params)
- Company-scoped saved reports & alert exports
- Company/website-scoped read-only firewall status & audit history
- Company overview & RBAC-enforced member management
- Website registration, domain validation, and activation toggles
- One-time plaintext API key display, metadata inspection, rotation & revocation
"""

from pathlib import Path
from typing import Any, Optional
import pandas as pd
import streamlit as st

from src.auth import switch_active_company_context
from src.database import (
    delete_report,
    get_blocked_ips,
    get_firewall_audit_logs,
    get_report_details,
    get_user_reports,
    sanitize_db_error,
)
from src.tenants import (
    add_company_member,
    get_user_company_membership,
    issue_website_api_key,
    list_company_members,
    list_company_websites,
    list_user_companies,
    list_website_api_keys,
    register_website,
    remove_company_member,
    revoke_website_api_key,
    rotate_website_api_key,
    set_website_status,
    update_company_member_role,
    update_website_details,
)


def _format_utc_epoch(epoch_val: Any) -> str:
    """Format Unix epoch seconds safely for display."""
    if not epoch_val:
        return "—"
    try:
        return pd.to_datetime(int(epoch_val), unit="s", utc=True).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return str(epoch_val)


def _flash_and_rerun(message: str) -> None:
    """Persist a one-time success message across Streamlit rerun boundaries."""
    st.session_state["_dashboard_flash_success"] = message
    st.rerun()


def _render_flash_success() -> None:
    """Render and consume any queued one-time success flash banner."""
    msg = st.session_state.pop("_dashboard_flash_success", None)
    if msg:
        st.success(msg)


def resolve_active_tenant_context(
    current_user: dict[str, Any],
    session_token: str,
    auth_gateway_url: str,
    db_path: Optional[Path | str] = None,
) -> tuple[list[dict[str, Any]], Optional[dict[str, Any]], Optional[str]]:
    """
    Resolve and validate the authenticated user's company memberships and active company.

    Never trusts arbitrary company_id URL query parameters; strips/ignores them and
    validates active membership against the database on every run.
    """
    tenant_error: Optional[str] = None

    # Reject / strip untrusted URL query parameter attempts cleanly
    if "company_id" in st.query_params:
        requested_param = str(st.query_params.get("company_id", "")).strip()
        try:
            del st.query_params["company_id"]
        except Exception:
            pass
        if requested_param:
            try:
                req_cid = int(requested_param)
                if not get_user_company_membership(current_user["id"], req_cid, db_path=db_path):
                    tenant_error = "Access denied: Cannot switch company via URL parameter."
            except ValueError:
                tenant_error = "Invalid company parameter ignored."

    memberships = list_user_companies(
        current_user["id"],
        db_path=db_path,
        active_company_id=st.session_state.get("active_company_id") or current_user.get("company_id"),
    )

    if not memberships and current_user.get("company_id") is not None:
        memberships = [
            {
                "company_id": current_user["company_id"],
                "name": current_user.get("company_name") or f"Organization #{current_user['company_id']}",
                "slug": current_user.get("company_slug") or f"company-{current_user['company_id']}",
                "status": "active",
                "role": current_user.get("company_role") or "analyst",
            }
        ]

    if not memberships:
        st.session_state.pop("active_company_id", None)
        return [], None, tenant_error

    desired_cid = st.session_state.get("active_company_id")
    active_company: Optional[dict[str, Any]] = None

    if desired_cid is not None:
        for item in memberships:
            if int(item["company_id"]) == int(desired_cid):
                # Re-verify live DB membership on every run
                verified = get_user_company_membership(current_user["id"], int(desired_cid), db_path=db_path)
                if verified or current_user.get("company_id") == int(desired_cid):
                    active_company = item
                    break
        if active_company is None:
            tenant_error = tenant_error or "Access denied: Selected company is not in your active memberships."
            st.session_state.pop("last_issued_api_key", None)

    if active_company is None:
        preferred_cid = current_user.get("company_id")
        if preferred_cid is not None:
            active_company = next(
                (m for m in memberships if int(m["company_id"]) == int(preferred_cid)),
                memberships[0],
            )
        else:
            active_company = memberships[0]
        st.session_state["active_company_id"] = int(active_company["company_id"])

    return memberships, active_company, tenant_error


def handle_company_switcher_sidebar(
    current_user: dict[str, Any],
    session_token: str,
    memberships: list[dict[str, Any]],
    active_company: Optional[dict[str, Any]],
    auth_gateway_url: str,
    db_path: Optional[Path | str] = None,
) -> Optional[dict[str, Any]]:
    """Render active company badge and authenticated company selector for multi-company users."""
    if not active_company:
        return None

    st.sidebar.info(
        f"🏢 **Company:** {active_company['name']}\n\n"
        f"Role: `{active_company['role']}` · Slug: `{active_company['slug']}`"
    )

    if len(memberships) > 1:
        label_to_id = {
            f"{m['name']} ({m['role']})": int(m["company_id"])
            for m in memberships
        }
        labels = list(label_to_id.keys())
        current_cid = int(active_company["company_id"])
        default_idx = next(
            (i for i, lbl in enumerate(labels) if label_to_id[lbl] == current_cid),
            0,
        )
        selected_label = st.sidebar.selectbox(
            "Switch Active Company:",
            options=labels,
            index=default_idx,
            key="company_switcher_select",
        )
        selected_cid = label_to_id[selected_label]
        if selected_cid != current_cid:
            switched, err = switch_active_company_context(
                session_token=session_token,
                company_id=selected_cid,
                auth_gateway_url=auth_gateway_url,
                db_path=db_path,
            )
            if switched:
                st.session_state["active_company_id"] = int(switched["company_id"])
                st.session_state.pop("last_issued_api_key", None)
                st.rerun()
            else:
                st.sidebar.error(err or "Failed to switch company context.")

    return active_company


def _website_lookup_map(
    current_user: dict[str, Any],
    active_company: dict[str, Any],
    db_path: Optional[Path | str] = None,
) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]]]:
    """Load websites scoped strictly to active_company cleanly."""
    try:
        sites = list_company_websites(
            company_id=int(active_company["company_id"]),
            requesting_user_id=int(current_user["id"]),
            db_path=db_path,
        )
    except Exception:
        sites = []
    return sites, {int(s["id"]): s for s in sites}


def render_saved_reports_view(
    current_user: dict[str, Any],
    active_company: dict[str, Any],
    db_path: Optional[Path | str] = None,
) -> None:
    """Display saved reports and alerts isolated strictly to active_company."""
    company_id = int(active_company["company_id"])
    st.subheader(f"📜 Saved Security Reports — {active_company['name']}")
    _render_flash_success()

    sites, site_map = _website_lookup_map(current_user, active_company, db_path=db_path)
    filter_options: dict[str, Optional[int]] = {"All Company Reports": None}
    for s in sites:
        filter_options[f"{s['name']} ({s['domain']})"] = int(s["id"])

    selected_filter_label = st.selectbox(
        "Filter Reports by Website:",
        options=list(filter_options.keys()),
        key="reports_website_filter",
    )
    selected_website_id = filter_options[selected_filter_label]

    reports = get_user_reports(
        user_id=int(current_user["id"]),
        db_path=db_path,
        company_id=company_id,
        website_id=selected_website_id,
    )
    if not reports:
        st.info("No saved reports found for this company/website scope yet. Analyze a log and click Save.")
        return

    report_display_map = {
        f"Report #{r['id']} - {r['report_title']} ({r['alert_count']} alerts)": int(r["id"])
        for r in reports
    }
    selected_report_label = st.selectbox(
        "Select Saved Report:",
        options=list(report_display_map.keys()),
        key="saved_report_selector",
    )
    selected_report_id = report_display_map[selected_report_label]

    try:
        saved_report_data = get_report_details(
            selected_report_id,
            requesting_user_id=int(current_user["id"]),
            db_path=db_path,
            company_id=company_id,
        )
    except PermissionError as exc:
        st.error(str(exc))
        return

    if not saved_report_data:
        st.warning("Selected report could not be loaded.")
        return

    site_badge = ""
    if saved_report_data.get("website_id") and int(saved_report_data["website_id"]) in site_map:
        w = site_map[int(saved_report_data["website_id"])]
        site_badge = f" | Website: {w['name']} ({w['domain']})"

    st.caption(
        f"Company: {active_company['name']}{site_badge} | Source: {saved_report_data['source_type']} | "
        f"Created: {_format_utc_epoch(saved_report_data['created_at'])}"
    )

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Total Events", f"{saved_report_data['total_events']:,}")
    kpi2.metric("Successful Logins", f"{saved_report_data['total_events'] - saved_report_data['failed_events']:,}")
    kpi3.metric("Failed Logins", f"{saved_report_data['failed_events']:,}")
    kpi4.metric("Security Alerts", f"{saved_report_data['alert_count']:,}")

    st.divider()
    st.subheader(f"🚨 Recorded Alerts ({len(saved_report_data['alerts'])} Detected)")
    if saved_report_data["alerts"]:
        saved_alerts_df = pd.DataFrame(saved_report_data["alerts"])
        st.dataframe(saved_alerts_df, use_container_width=True, hide_index=True)

        csv_download = saved_alerts_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="📥 Export Report Alerts as CSV",
            data=csv_download,
            file_name=f"company_{company_id}_report_{saved_report_data['id']}_alerts.csv",
            mime="text/csv",
        )
    else:
        st.success("No alerts recorded for this report.")

    if active_company["role"] in ("owner", "admin") or saved_report_data["user_id"] == current_user["id"]:
        if st.button("🗑️ Delete This Saved Report", type="secondary", key="delete_saved_report_btn"):
            deleted = delete_report(
                saved_report_data["id"],
                requesting_user_id=int(current_user["id"]),
                db_path=db_path,
                company_id=company_id,
            )
            if deleted:
                _flash_and_rerun("Report deleted successfully.")
            else:
                st.error("Unable to delete this report.")


def render_firewall_status_view(
    current_user: dict[str, Any],
    active_company: dict[str, Any],
    db_path: Optional[Path | str] = None,
) -> None:
    """Display application blacklist rules and defense audit logs scoped to active_company."""
    company_id = int(active_company["company_id"])
    st.subheader(f"🛡️ Automated Application Blacklist & Audits — {active_company['name']}")
    st.caption(
        "Read-only company & website-scoped IP blacklisting state enforced at ingestion and customer gateways."
    )

    sites, site_map = _website_lookup_map(current_user, active_company, db_path=db_path)
    fw_options: dict[str, Optional[int]] = {"All Websites in Company": None}
    for s in sites:
        fw_options[f"{s['name']} ({s['domain']})"] = int(s["id"])

    selected_fw_label = st.selectbox(
        "Filter Firewall View by Website:",
        options=list(fw_options.keys()),
        key="firewall_website_filter",
    )
    selected_website_id = fw_options[selected_fw_label]

    tab1, tab2 = st.tabs(["🔒 Active Blocked IPs", "📋 Firewall Defense Audit Log"])
    with tab1:
        blocked = get_blocked_ips(
            requesting_user_id=int(current_user["id"]),
            db_path=db_path,
            company_id=company_id,
            website_id=selected_website_id,
        )
        if blocked:
            st.metric("Total Blocked IP Records", len(blocked))
            blocked_df = pd.DataFrame(blocked)
            if "website_id" in blocked_df.columns:
                blocked_df["Website"] = blocked_df["website_id"].apply(
                    lambda wid: site_map[int(wid)]["name"] if wid is not None and int(wid) in site_map else f"Website #{wid}"
                )
            if "blocked_at" in blocked_df.columns:
                blocked_df["Blocked At (UTC)"] = pd.to_datetime(blocked_df["blocked_at"], unit="s", utc=True).dt.strftime("%Y-%m-%d %H:%M:%S")
            if "expires_at" in blocked_df.columns:
                blocked_df["Expires At (UTC)"] = pd.to_datetime(blocked_df["expires_at"], unit="s", utc=True).dt.strftime("%Y-%m-%d %H:%M:%S")
            st.dataframe(blocked_df, use_container_width=True, hide_index=True)
        else:
            st.info("No IP addresses are currently blocked for this company/website.")

    with tab2:
        audits = get_firewall_audit_logs(
            requesting_user_id=int(current_user["id"]),
            db_path=db_path,
            company_id=company_id,
            website_id=selected_website_id,
        )
        if audits:
            st.metric("Total Defense Audit Actions", len(audits))
            audits_df = pd.DataFrame(audits)
            if "website_id" in audits_df.columns:
                audits_df["Website"] = audits_df["website_id"].apply(
                    lambda wid: site_map[int(wid)]["name"] if wid is not None and int(wid) in site_map else f"Website #{wid}"
                )
            if "executed_at" in audits_df.columns:
                audits_df["Executed At (UTC)"] = pd.to_datetime(audits_df["executed_at"], unit="s", utc=True).dt.strftime("%Y-%m-%d %H:%M:%S")
            st.dataframe(audits_df, use_container_width=True, hide_index=True)
        else:
            st.info("No firewall audit actions recorded yet for this company/website.")


def render_company_management_view(
    current_user: dict[str, Any],
    active_company: dict[str, Any],
    db_path: Optional[Path | str] = None,
) -> None:
    """Render company overview, member directory, and RBAC-guarded membership actions."""
    company_id = int(active_company["company_id"])
    caller_role = str(active_company["role"]).lower()
    st.subheader(f"🏢 Company Management — {active_company['name']}")
    _render_flash_success()

    try:
        members = list_company_members(company_id, int(current_user["id"]), db_path=db_path)
    except Exception as exc:
        st.error(f"Could not load company members: {sanitize_db_error(exc)}")
        return

    sites, _ = _website_lookup_map(current_user, active_company, db_path=db_path)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Company Name", active_company["name"])
    m2.metric("Company Slug", active_company["slug"])
    m3.metric("Your Role", caller_role.upper())
    m4.metric("Members / Websites", f"{len(members)} / {len(sites)}")

    st.divider()
    st.markdown("### 👥 Company Members")
    if members:
        members_df = pd.DataFrame(
            [
                {
                    "User ID": m["user_id"],
                    "Username": m["username"],
                    "Email": m["email"],
                    "Role": m["role"],
                    "Joined": _format_utc_epoch(m.get("created_at")),
                }
                for m in members
            ]
        )
        st.dataframe(members_df, use_container_width=True, hide_index=True)

    if caller_role not in ("owner", "admin"):
        st.info("Read-only view: Only a company owner or admin can add, update, or remove members.")
        return

    st.divider()
    col_add, col_edit = st.columns(2)

    with col_add:
        st.markdown("#### ➕ Add Member")
        with st.form("add_company_member_form"):
            identifier = st.text_input("Existing Username or Email:")
            role_choices = ["analyst", "admin", "owner"] if caller_role == "owner" else ["analyst", "admin"]
            new_role = st.selectbox("Assign Role:", options=role_choices)
            submit_add = st.form_submit_button("Add Member", type="primary")
            if submit_add:
                try:
                    added = add_company_member(
                        company_id=company_id,
                        requesting_user_id=int(current_user["id"]),
                        target_identifier=identifier,
                        role=new_role,
                        db_path=db_path,
                    )
                    _flash_and_rerun(f"Added **{added['username']}** as `{added['role']}`.")
                except Exception as exc:
                    st.error(str(exc))

    with col_edit:
        st.markdown("#### 🔧 Manage Existing Member")
        manageable = [
            m for m in members
            if caller_role == "owner" or m["role"] != "owner"
        ]
        if not manageable:
            st.info("No members available for modification with your current role.")
        else:
            member_map = {f"{m['username']} ({m['email']}) [{m['role']}]": m for m in manageable}
            selected_member_lbl = st.selectbox("Select Member:", options=list(member_map.keys()), key="manage_member_select")
            selected_member = member_map[selected_member_lbl]
            target_uid = int(selected_member["user_id"])

            role_choices = ["analyst", "admin", "owner"] if caller_role == "owner" else ["analyst", "admin"]
            cur_idx = role_choices.index(selected_member["role"]) if selected_member["role"] in role_choices else 0
            updated_role = st.selectbox("New Role:", options=role_choices, index=cur_idx, key="update_member_role_select")

            b1, b2 = st.columns(2)
            with b1:
                if st.button("Update Role", key="btn_update_member_role", use_container_width=True):
                    try:
                        res = update_company_member_role(
                            company_id=company_id,
                            requesting_user_id=int(current_user["id"]),
                            target_user_id=target_uid,
                            new_role=updated_role,
                            db_path=db_path,
                        )
                        _flash_and_rerun(f"Updated **{res['username']}** to `{res['role']}`.")
                    except Exception as exc:
                        st.error(str(exc))
            with b2:
                if st.button("Remove Member", key="btn_remove_member", use_container_width=True):
                    try:
                        removed = remove_company_member(
                            company_id=company_id,
                            requesting_user_id=int(current_user["id"]),
                            target_user_id=target_uid,
                            db_path=db_path,
                        )
                        if removed:
                            _flash_and_rerun(f"Removed **{selected_member['username']}** from {active_company['name']}.")
                        else:
                            st.warning("Member could not be removed.")
                    except Exception as exc:
                        st.error(str(exc))


def render_websites_view(
    current_user: dict[str, Any],
    active_company: dict[str, Any],
    db_path: Optional[Path | str] = None,
) -> None:
    """Render registered websites and owner/admin website management controls."""
    company_id = int(active_company["company_id"])
    caller_role = str(active_company["role"]).lower()
    st.subheader(f"🌐 Registered Websites — {active_company['name']}")
    _render_flash_success()

    try:
        sites = list_company_websites(company_id, int(current_user["id"]), db_path=db_path)
    except Exception as exc:
        st.error(f"Could not load websites: {sanitize_db_error(exc)}")
        return

    if sites:
        sites_df = pd.DataFrame(
            [
                {
                    "ID": s["id"],
                    "Name": s["name"],
                    "Domain": s["domain"],
                    "Environment": s["environment"],
                    "Status": s["status"],
                    "Created": _format_utc_epoch(s.get("created_at")),
                }
                for s in sites
            ]
        )
        st.dataframe(sites_df, use_container_width=True, hide_index=True)
    else:
        st.info("No websites registered for this company yet.")

    if caller_role not in ("owner", "admin"):
        st.info("Read-only view: Only a company owner or admin can register or modify websites.")
        return

    st.divider()
    col_new, col_upd = st.columns(2)

    with col_new:
        st.markdown("#### ➕ Register Website")
        with st.form("register_website_form"):
            site_name = st.text_input("Website Display Name:", placeholder="Acme Customer Portal")
            site_domain = st.text_input("Domain / Hostname:", placeholder="login.acme.com")
            site_env = st.selectbox("Environment:", options=["production", "staging", "demo"])
            if st.form_submit_button("Register Website", type="primary"):
                try:
                    created = register_website(
                        company_id=company_id,
                        requesting_user_id=int(current_user["id"]),
                        name=site_name,
                        domain=site_domain,
                        environment=site_env,
                        db_path=db_path,
                    )
                    _flash_and_rerun(f"Registered **{created['name']}** (`{created['domain']}`).")
                except Exception as exc:
                    st.error(str(exc))

    with col_upd:
        st.markdown("#### ✏️ Update / Toggle Website Status")
        if not sites:
            st.info("Register a website first to manage its settings.")
        else:
            site_map = {f"#{s['id']} - {s['name']} ({s['domain']}) [{s['status']}]": s for s in sites}
            sel_site_label = st.selectbox("Select Website:", options=list(site_map.keys()), key="update_website_select")
            sel_site = site_map[sel_site_label]
            sel_wid = int(sel_site["id"])

            edit_name = st.text_input("Website Name:", value=sel_site["name"], key="edit_website_name")
            edit_domain = st.text_input("Domain:", value=sel_site["domain"], key="edit_website_domain")
            env_opts = ["production", "staging", "demo"]
            env_idx = env_opts.index(sel_site["environment"]) if sel_site["environment"] in env_opts else 0
            edit_env = st.selectbox("Environment:", options=env_opts, index=env_idx, key="edit_website_env")

            b1, b2 = st.columns(2)
            with b1:
                if st.button("Save Changes", key="btn_save_website_changes", use_container_width=True):
                    try:
                        updated = update_website_details(
                            company_id=company_id,
                            website_id=sel_wid,
                            requesting_user_id=int(current_user["id"]),
                            name=edit_name,
                            domain=edit_domain,
                            environment=edit_env,
                            db_path=db_path,
                        )
                        _flash_and_rerun(f"Updated **{updated['name']}**.")
                    except Exception as exc:
                        st.error(str(exc))
            with b2:
                next_status = "disabled" if sel_site["status"] == "active" else "active"
                action_lbl = "Deactivate Website" if next_status == "disabled" else "Activate Website"
                if st.button(action_lbl, key="btn_toggle_website_status", use_container_width=True):
                    try:
                        toggled = set_website_status(
                            company_id=company_id,
                            website_id=sel_wid,
                            requesting_user_id=int(current_user["id"]),
                            status=next_status,
                            db_path=db_path,
                        )
                        _flash_and_rerun(f"Website **{toggled['name']}** is now `{toggled['status']}`.")
                    except Exception as exc:
                        st.error(str(exc))


def render_api_keys_view(
    current_user: dict[str, Any],
    active_company: dict[str, Any],
    auth_gateway_url: str,
    db_path: Optional[Path | str] = None,
) -> None:
    """Render secure website API key lifecycle (one-time reveal, metadata, rotate, revoke)."""
    company_id = int(active_company["company_id"])
    caller_role = str(active_company["role"]).lower()
    st.subheader(f"🔑 Website API Keys — {active_company['name']}")
    _render_flash_success()

    sites, _ = _website_lookup_map(current_user, active_company, db_path=db_path)
    if not sites:
        st.info("Register an active website under the **Websites** section before generating API keys.")
        return

    site_map = {f"#{s['id']} - {s['name']} ({s['domain']}) [{s['status']}]": s for s in sites}
    selected_site_label = st.selectbox(
        "Select Website:",
        options=list(site_map.keys()),
        key="api_keys_website_selector",
    )
    selected_site = site_map[selected_site_label]
    selected_wid = int(selected_site["id"])

    # Clear ephemeral one-time key if user switched to another company or website
    revealed = st.session_state.get("last_issued_api_key")
    if revealed and (
        int(revealed.get("company_id", -1)) != company_id
        or int(revealed.get("website_id", -1)) != selected_wid
    ):
        st.session_state.pop("last_issued_api_key", None)
        revealed = None

    if revealed:
        st.warning(
            "⚠️ **Copy your new API key now.** For your security, full API keys are only shown once "
            "immediately after creation or rotation and cannot be retrieved later."
        )
        st.code(revealed["api_key"], language=None)
        if st.button("✅ I have copied the key (Clear from screen)", key="clear_revealed_api_key"):
            st.session_state.pop("last_issued_api_key", None)
            st.rerun()

    try:
        key_rows = list_website_api_keys(
            company_id=company_id,
            requesting_user_id=int(current_user["id"]),
            website_id=selected_wid,
            db_path=db_path,
        )
    except Exception as exc:
        st.error(f"Failed to load API key metadata: {sanitize_db_error(exc)}")
        key_rows = []

    st.markdown("### 📋 Registered Key Metadata (Hashes & Raw Keys Never Exposed)")
    if key_rows:
        display_rows = [
            {
                "Key ID": k["key_id"],
                "Key Prefix": k["key_prefix"],
                "Label": k["label"],
                "Status": "ACTIVE" if k["is_active"] else "REVOKED",
                "Created": _format_utc_epoch(k.get("created_at")),
                "Last Used": _format_utc_epoch(k.get("last_used_at")),
                "Revoked": _format_utc_epoch(k.get("revoked_at")),
            }
            for k in key_rows
        ]
        st.dataframe(pd.DataFrame(display_rows), use_container_width=True, hide_index=True)
    else:
        st.info("No API keys issued yet for this website.")

    if caller_role in ("owner", "admin"):
        st.divider()
        col_gen, col_rot, col_rev = st.columns(3)

        with col_gen:
            st.markdown("#### ✨ Generate Key")
            key_label = st.text_input("Key Label:", value="Production Ingestion Key", key="new_api_key_label")
            if st.button("Generate API Key", type="primary", key="btn_generate_api_key", use_container_width=True):
                try:
                    issued = issue_website_api_key(
                        company_id=company_id,
                        website_id=selected_wid,
                        requesting_user_id=int(current_user["id"]),
                        label=key_label,
                        db_path=db_path,
                    )
                    st.session_state["last_issued_api_key"] = issued
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

        with col_rot:
            st.markdown("#### 🔄 Rotate Key")
            rot_label = st.text_input("Rotated Key Label:", value="Rotated Production Key", key="rotate_api_key_label")
            if st.button("Rotate Active Keys", key="btn_rotate_api_key", use_container_width=True):
                try:
                    rotated = rotate_website_api_key(
                        company_id=company_id,
                        website_id=selected_wid,
                        requesting_user_id=int(current_user["id"]),
                        label=rot_label,
                        db_path=db_path,
                    )
                    st.session_state["last_issued_api_key"] = rotated
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

        with col_rev:
            st.markdown("#### 🚫 Revoke Key")
            active_keys = [k for k in key_rows if k["is_active"]]
            if not active_keys:
                st.caption("No active keys available to revoke.")
            else:
                revoke_map = {
                    f"#{k['key_id']} ({k['key_prefix']}... — {k['label']})": int(k["key_id"])
                    for k in active_keys
                }
                sel_revoke_lbl = st.selectbox("Select Active Key:", options=list(revoke_map.keys()), key="revoke_key_select")
                if st.button("Revoke Selected Key", key="btn_revoke_api_key", use_container_width=True):
                    try:
                        ok = revoke_website_api_key(
                            company_id=company_id,
                            key_id=revoke_map[sel_revoke_lbl],
                            requesting_user_id=int(current_user["id"]),
                            db_path=db_path,
                        )
                        if ok:
                            st.session_state.pop("last_issued_api_key", None)
                            _flash_and_rerun("API key revoked immediately.")
                        else:
                            st.warning("Key was already inactive or unavailable.")
                    except Exception as exc:
                        st.error(str(exc))
    else:
        st.info("Read-only view: Only a company owner or admin can generate, rotate, or revoke API keys.")

    with st.expander("📘 Website Developer Integration Guide", expanded=False):
        st.markdown(
            f"""
Send live authentication events and pre-login blacklist checks from **{selected_site['domain']}** using your one-time API key:

```bash
# 1. Pre-login blacklist check
curl -H "X-API-Key: <YOUR_WEBSITE_API_KEY>" \\
  "{auth_gateway_url}/api/blacklist/check?ip=203.0.113.10"

# 2. Ingest authentication event (SUCCESS or FAILURE)
curl -X POST "{auth_gateway_url}/api/events/ingest" \\
  -H "X-API-Key: <YOUR_WEBSITE_API_KEY>" \\
  -H "Content-Type: application/json" \\
  -d '{{"source_ip": "203.0.113.10", "username": "alice", "event_type": "LOGIN", "status": "FAILURE"}}'
```
"""
        )
