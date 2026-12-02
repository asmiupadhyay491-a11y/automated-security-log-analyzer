"""
app.py - Automated Security Log Analyzer Web Dashboard.

A beginner-friendly Streamlit application for analyzing authentication logs,
validating CSV files, and detecting brute-force security threats.

Supports:
- Persistent authenticated sessions via HttpOnly cookie from Flask Auth Gateway.
- User-scoped report history saving and loading from SQLite.
- Seamless guest mode fallback (preserves all original CSV analysis functionality).
"""

import os
from pathlib import Path
from typing import Optional
import plotly.express as px
import pandas as pd
import streamlit as st

from src.validator import validate_and_clean_logs
from src.detector import run_all_detections, alerts_to_dataframe
from src.auth import exchange_authorization_code, revoke_session, validate_session
from src.database import (
    init_database,
    save_analysis_report,
    get_backend,
)
from src.dashboard_views import (
    handle_company_switcher_sidebar,
    render_api_keys_view,
    render_company_management_view,
    render_firewall_status_view,
    render_saved_reports_view,
    render_websites_view,
    resolve_active_tenant_context,
)
from src.tenants import list_company_websites


def _get_config_var(name: str, default: Optional[str] = None) -> Optional[str]:
    """Read configuration from environment variables, falling back safely to st.secrets."""
    val = os.getenv(name)
    if val and val.strip():
        return val.strip()
    try:
        secret_val = st.secrets.get(name)
        if secret_val is not None and str(secret_val).strip():
            return str(secret_val).strip()
    except Exception:
        pass
    return default


def _hydrate_env_from_secrets() -> None:
    """Populate missing runtime environment variables from st.secrets on Streamlit Cloud."""
    for key in ("DB_BACKEND", "DATABASE_URL", "AUTH_GATEWAY_URL", "AUTH_HANDOFF_SECRET"):
        if not os.getenv(key):
            val = _get_config_var(key)
            if val:
                os.environ[key] = val


_hydrate_env_from_secrets()

# Optional isolated SQLite test DB override (unused in production/Supabase)
configured_db_path = _get_config_var("ANALYZER_SQLITE_DB_PATH")

# Initialize database tables / verify backend connection
init_database(db_path=configured_db_path)

# Page configuration
st.set_page_config(
    page_title="Automated Security Log Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# App Title & Overview
st.title("🛡️ Automated Security Log Analyzer")
st.markdown(
    """
This tool ingests authentication security logs, validates their structure, and identifies
suspicious activities like **IP Brute-Force** and **Distributed Account Targeting (Password Spraying)**
using a sliding-window detection algorithm.
"""
)

# ==========================================
# 0. Check Persistent Authentication Session
# ==========================================
auth_gateway_url = (_get_config_var("AUTH_GATEWAY_URL", "http://localhost:5000") or "http://localhost:5000").rstrip("/")
handoff_secret = _get_config_var("AUTH_HANDOFF_SECRET", "")

handoff_error: Optional[str] = None
auth_code = st.query_params.get("auth_code")
if auth_code:
    # Remove single-use authorization code from URL parameters immediately
    try:
        del st.query_params["auth_code"]
    except Exception:
        pass
    exchanged_token, handoff_error = exchange_authorization_code(
        auth_code=str(auth_code),
        auth_gateway_url=auth_gateway_url,
        handoff_secret=handoff_secret or "",
    )
    if exchanged_token:
        st.session_state["session_token"] = exchanged_token

session_token = st.session_state.get("session_token") or st.context.cookies.get("session_token")
current_user = validate_session(session_token, db_path=configured_db_path) if session_token else None
if session_token and not current_user:
    # Clear stale or revoked session from server session state
    st.session_state.pop("session_token", None)
    st.session_state.pop("active_company_id", None)
    st.session_state.pop("last_issued_api_key", None)

active_backend = get_backend(db_path=configured_db_path)
backend_badge = "Cloud Supabase (RLS Active)" if active_backend == "supabase" else "Local SQLite (Offline)"

st.sidebar.header("👤 1. Analyst Session")
st.sidebar.caption(f"Backend: **{backend_badge}**")
if handoff_error:
    st.sidebar.warning(handoff_error)

active_company = None
company_memberships = []
tenant_warning = None

if current_user:
    st.sidebar.success(f"Authenticated as **{current_user['username']}** ({current_user['role']})")
    company_memberships, active_company, tenant_warning = resolve_active_tenant_context(
        current_user=current_user,
        session_token=session_token or "",
        auth_gateway_url=auth_gateway_url,
        db_path=configured_db_path,
    )
    if tenant_warning:
        st.sidebar.error(tenant_warning)
    if active_company:
        active_company = handle_company_switcher_sidebar(
            current_user=current_user,
            session_token=session_token or "",
            memberships=company_memberships,
            active_company=active_company,
            auth_gateway_url=auth_gateway_url,
            db_path=configured_db_path,
        )
    out_col1, out_col2 = st.sidebar.columns(2)
    with out_col1:
        if st.button("🚪 Sign Out", use_container_width=True):
            if session_token:
                revoke_session(session_token, db_path=configured_db_path)
            st.session_state.pop("session_token", None)
            st.session_state.pop("active_company_id", None)
            st.session_state.pop("last_issued_api_key", None)
            st.rerun()
    with out_col2:
        st.markdown(f"[Gateway Logout]({auth_gateway_url}/logout)")
else:
    st.sidebar.info(
        f"Browsing as **Guest**. [🔑 Sign In via Auth Gateway]({auth_gateway_url}/login) "
        f"or [Register Company]({auth_gateway_url}/register-company) "
        "to manage websites and access company reports."
    )

st.sidebar.divider()

# ==========================================
# Sidebar: Configuration & Data Source
# ==========================================
st.sidebar.header("📁 2. Workspace & Data Source")

source_options = ["Use Sample Dataset", "Upload CSV File"]
if current_user and active_company:
    source_options.extend(
        [
            "Company Saved Reports",
            "Firewall Status (Read-Only)",
            "Company Management",
            "Websites",
            "API Keys",
        ]
    )

data_source_mode = st.sidebar.radio(
    "Choose View / Source:",
    options=source_options,
    index=0,
    help="Analyze sample/CSV logs or manage your company's websites, API keys, reports, and firewall rules.",
)

if data_source_mode != "API Keys":
    st.session_state.pop("last_issued_api_key", None)

sample_options = {
    "Normal Activity (Benign, 0 threats)": "data/sample_normal_traffic.csv",
    "IP Brute-Force Attack (Planted IP 198.51.100.45)": "data/sample_ip_bruteforce.csv",
    "Distributed Account Targeting (Target: clara.oswald)": "data/sample_user_targeted.csv",
    "Malformed / Edge-Case Dataset (Validation Test)": "data/sample_malformed.csv",
}

active_file_or_path = None
active_file_name = ""

if data_source_mode == "Use Sample Dataset":
    selected_sample = st.sidebar.selectbox("Select Sample Dataset:", list(sample_options.keys()))
    sample_path = Path(sample_options[selected_sample])
    if sample_path.exists():
        active_file_or_path = sample_path
        active_file_name = sample_path.name
    else:
        st.sidebar.error(f"Sample file not found: {sample_path}")
elif data_source_mode == "Upload CSV File":
    uploaded_file = st.sidebar.file_uploader(
        "Upload Security Log (CSV)",
        type=["csv"],
        help="Required columns: timestamp, source_ip, username, event_type, status",
    )
    if uploaded_file is not None:
        active_file_or_path = uploaded_file
        active_file_name = uploaded_file.name

st.sidebar.divider()

# Sidebar: Detection Rules Configuration
st.sidebar.header("⚙️ 3. Detection Parameters")
failure_threshold = st.sidebar.slider(
    "Failure Threshold (Attempts):",
    min_value=2,
    max_value=20,
    value=5,
    help="Minimum number of failed logins within the time window required to trigger an alert.",
)

window_minutes = st.sidebar.slider(
    "Sliding Window (Minutes):",
    min_value=1,
    max_value=30,
    value=5,
    help="Time interval to inspect for consecutive failed login bursts.",
)

st.sidebar.info(
    f"**Active Rule:** Flag when $\\ge {failure_threshold}$ failures occur within any "
    f"${window_minutes}$-minute interval."
)

# ==========================================
# Main Dashboard Execution Flow
# ==========================================

# Path A: Multi-Tenant Workspace Views (Authenticated & Validated Company Context)
if current_user and active_company:
    if data_source_mode == "Company Saved Reports":
        render_saved_reports_view(current_user, active_company, db_path=configured_db_path)
        st.stop()
    if data_source_mode == "Firewall Status (Read-Only)":
        render_firewall_status_view(current_user, active_company, db_path=configured_db_path)
        st.stop()
    if data_source_mode == "Company Management":
        render_company_management_view(current_user, active_company, db_path=configured_db_path)
        st.stop()
    if data_source_mode == "Websites":
        render_websites_view(current_user, active_company, db_path=configured_db_path)
        st.stop()
    if data_source_mode == "API Keys":
        render_api_keys_view(
            current_user,
            active_company,
            auth_gateway_url=auth_gateway_url,
            db_path=configured_db_path,
        )
        st.stop()

# Path C: Analyzing Live Input (File or Sample Dataset)
if active_file_or_path is None:
    st.info("👈 Please select a sample dataset or upload a CSV file from the sidebar to begin analysis.")
    st.stop()

# Step 1: Run Validation
with st.spinner(f"Ingesting and validating '{active_file_name}'..."):
    validation_report = validate_and_clean_logs(active_file_or_path)

# Handle Fatal Validation Failures
if not validation_report.is_valid:
    st.error("❌ Data Validation Failed!")
    for err in validation_report.errors:
        st.write(f"- {err}")
    if validation_report.warnings:
        with st.expander("Show Detailed Warnings"):
            for w in validation_report.warnings:
                st.write(f"- {w}")
    st.stop()

# Show non-fatal validation warnings if any
if validation_report.warnings or validation_report.excluded_rows > 0:
    with st.expander(
        f"⚠️ Data Quality Notice: {validation_report.accepted_rows} rows accepted, "
        f"{validation_report.corrected_rows} corrected, {validation_report.excluded_rows} excluded",
        expanded=False,
    ):
        st.write(
            f"**Total initial rows:** {validation_report.total_rows} | "
            f"**Accepted:** {validation_report.accepted_rows} | "
            f"**Corrected:** {validation_report.corrected_rows} | "
            f"**Excluded:** {validation_report.excluded_rows}"
        )
        st.markdown("**Validation Log Notes:**")
        for w in validation_report.warnings:
            st.text(f"• {w}")

cleaned_df = validation_report.cleaned_df

# Step 2: Summary Metrics (KPI Cards)
st.subheader("📊 Executive Summary")
total_events = len(cleaned_df)
failed_events = int((cleaned_df["status"] == "FAILURE").sum())
success_events = total_events - failed_events
success_rate = (success_events / total_events * 100) if total_events > 0 else 0.0

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Events", f"{total_events:,}")
col2.metric("Successful Logins", f"{success_events:,}")
col3.metric("Failed Logins", f"{failed_events:,}")
col4.metric("Success Rate", f"{success_rate:.1f}%")

st.divider()

# Step 3: Run Threat Detection Engine
alerts = run_all_detections(
    cleaned_df, threshold=failure_threshold, window_minutes=window_minutes
)
alerts_df = alerts_to_dataframe(alerts)

# Save to Report History (Scoped strictly to authenticated user & active company)
if current_user and active_company:
    company_sites = list_company_websites(
        company_id=int(active_company["company_id"]),
        requesting_user_id=int(current_user["id"]),
        db_path=configured_db_path,
    )
    site_attach_options: dict[str, Optional[int]] = {"None (Company-Wide CSV / Upload)": None}
    for s in company_sites:
        site_attach_options[f"{s['name']} ({s['domain']})"] = int(s["id"])

    save_col1, save_col2, save_col3 = st.columns([2, 2, 1])
    with save_col1:
        report_title_input = st.text_input(
            "Report Title for History:",
            value=f"Analysis of {active_file_name}",
            help="Give this report a recognizable name to store under your active company workspace.",
        )
    with save_col2:
        selected_attach_label = st.selectbox(
            "Associate with Website (Optional):",
            options=list(site_attach_options.keys()),
            key="save_report_website_select",
        )
    with save_col3:
        st.write("")
        st.write("")
        if st.button("💾 Save to Company History", type="primary"):
            new_rep_id = save_analysis_report(
                user_id=int(current_user["id"]),
                report_title=report_title_input,
                source_type=data_source_mode,
                total_events=total_events,
                failed_events=failed_events,
                alert_count=len(alerts),
                logs_df=cleaned_df,
                alerts_df=alerts_df,
                db_path=configured_db_path,
                company_id=int(active_company["company_id"]),
                website_id=site_attach_options[selected_attach_label],
            )
            st.success(f"Report #{new_rep_id} saved to {active_company['name']}!")

# Step 4: Display Alerts Section
st.subheader(f"🚨 Security Alerts ({len(alerts)} Detected)")

if alerts:
    # Filter Controls
    filter_col1, filter_col2, download_col = st.columns([2, 2, 2])

    with filter_col1:
        severity_options = ["All"] + sorted(list(alerts_df["Severity"].unique()))
        selected_severity = st.selectbox("Filter by Severity:", severity_options)

    with filter_col2:
        rule_options = ["All"] + sorted(list(alerts_df["Detection Rule"].unique()))
        selected_rule = st.selectbox("Filter by Detection Rule:", rule_options)

    # Apply Filters
    filtered_alerts = alerts_df.copy()
    if selected_severity != "All":
        filtered_alerts = filtered_alerts[filtered_alerts["Severity"] == selected_severity]
    if selected_rule != "All":
        filtered_alerts = filtered_alerts[filtered_alerts["Detection Rule"] == selected_rule]

    # Download Button
    with download_col:
        st.write("")  # spacing
        st.write("")  # spacing
        csv_data = filtered_alerts.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="📥 Download Alerts as CSV",
            data=csv_data,
            file_name=f"alerts_{active_file_name}.csv",
            mime="text/csv",
            help="Export the filtered alert findings as a CSV file.",
        )

    # Render Table
    if not filtered_alerts.empty:
        st.dataframe(
            filtered_alerts,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No alerts match your current filter selections.")
else:
    st.success(
        f"✅ Clean Log Profile: No brute-force or rapid failure bursts detected with threshold "
        f"$\\ge {failure_threshold}$ failures in ${window_minutes}$ minutes."
    )

st.divider()

# Step 5: Visual Analytics (Plotly Charts)
st.subheader("📈 Visual Analytics")
viz_col1, viz_col2 = st.columns(2)

with viz_col1:
    # Top Suspicious IPs by Failure Count
    failure_ip_counts = (
        cleaned_df[cleaned_df["status"] == "FAILURE"]["source_ip"]
        .value_counts()
        .reset_index()
    )
    failure_ip_counts.columns = ["source_ip", "failures"]

    if not failure_ip_counts.empty:
        fig_ips = px.bar(
            failure_ip_counts.head(7),
            x="failures",
            y="source_ip",
            orientation="h",
            title="Top Source IPs by Failed Attempts",
            labels={"failures": "Failed Login Attempts", "source_ip": "Source IP"},
            color="failures",
            color_continuous_scale="Reds",
        )
        fig_ips.update_layout(yaxis={"autorange": "reversed"}, height=320, margin=dict(l=10, r=10, t=40, b=10))
        st.plotly_chart(fig_ips, use_container_width=True)
    else:
        st.info("No failed logins present to display IP failure chart.")

with viz_col2:
    # Event Timeline Chart (Resampled by 5-minute intervals)
    timeline_df = cleaned_df.copy()
    timeline_df["interval"] = timeline_df["timestamp"].dt.floor("5min")
    timeline_counts = (
        timeline_df.groupby(["interval", "status"]).size().reset_index(name="event_count")
    )

    if not timeline_counts.empty:
        fig_timeline = px.line(
            timeline_counts,
            x="interval",
            y="event_count",
            color="status",
            title="Login Events Over Time (5-minute Bins)",
            labels={"interval": "Time", "event_count": "Logins", "status": "Status"},
            color_discrete_map={"SUCCESS": "#2ecc71", "FAILURE": "#e74c3c"},
            markers=True,
        )
        fig_timeline.update_layout(height=320, margin=dict(l=10, r=10, t=40, b=10))
        st.plotly_chart(fig_timeline, use_container_width=True)
    else:
        st.info("No events to display in timeline.")

# Step 6: Raw Log Data Explorer
with st.expander("🔍 Raw Log Data Explorer (Cleaned Records)", expanded=False):
    search_query = st.text_input("Search raw logs by IP or Username:", "")
    view_df = cleaned_df.copy()
    if search_query:
        view_df = view_df[
            view_df["source_ip"].str.contains(search_query, case=False, na=False)
            | view_df["username"].str.contains(search_query, case=False, na=False)
        ]
    st.dataframe(view_df, use_container_width=True, hide_index=True)
