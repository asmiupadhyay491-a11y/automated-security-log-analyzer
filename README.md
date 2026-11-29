# Automated Security Log Analyzer

A comprehensive, production-grade security intelligence platform and threat detection engine. The system ingests authentication logs from static CSV files and live event streams, detects brute-force and credential-stuffing attacks using sliding-window algorithms, enforces automated application-level IP blacklisting, and provides an interactive security analyst dashboard backed by hardened Supabase PostgreSQL storage with Row Level Security (RLS).

---

## Table of Contents

- [1. Project Overview & Objectives](#1-project-overview--objectives)
- [2. Features & Functionality](#2-features--functionality)
- [3. System Architecture & Workflow](#3-system-architecture--workflow)
- [4. Technologies & Tools](#4-technologies--tools)
- [5. Project Folder Structure](#5-project-folder-structure)
- [6. Installation Instructions (Windows)](#6-installation-instructions-windows)
- [7. Environment Configuration](#7-environment-configuration)
- [8. Starting Application Services](#8-starting-application-services)
- [9. Application URLs & Default Accounts](#9-application-urls--default-accounts)
- [10. Running Automated Tests](#10-running-automated-tests)
- [11. Security Features & Architecture Limitations](#11-security-features--architecture-limitations)
- [12. Future Improvements](#12-future-improvements)

---

## 1. Project Overview & Objectives

Modern enterprise web applications face constant automated credential-stuffing and distributed brute-force attacks. The **Automated Security Log Analyzer** bridges offline post-incident log forensics and real-time active defense:

1. **Forensic Log Analysis**: Rapidly ingest and validate batch CSV authentication logs to identify attack patterns across historical data.
2. **Streaming Event Ingestion**: Provide an authenticated REST API for external web applications to stream live authentication telemetry (`LOGIN`, `LOGOUT`, `REGISTER`).
3. **Automated Threat Detection**: Detect anomalous failure bursts using configurable sliding-window algorithms.
4. **Active Defense**: Automatically blacklist attacking IP addresses upon reaching threat thresholds and reject subsequent connection attempts.
5. **Multi-Tenant Analyst Portal**: Give security analysts a dedicated dashboard to visualize alerts, inspect logs, save and manage persistent forensic reports, and review firewall audit trails.
6. **Hardened Cloud Architecture**: Store data in a multi-role Supabase PostgreSQL database governed by Row Level Security (RLS) and strict least-privilege principles, with full local SQLite fallback for offline development.

---

## 2. Features & Functionality

### A. Forensic Log Ingestion & Validation
- **Schema & Type Enforcement**: Validates required columns (`timestamp`, `source_ip`, `username`, `event_type`, `status`), parses diverse timestamp formats (ISO-8601, RFC-2822, Unix epoch), and validates IPv4 and IPv6 addresses using Python's `ipaddress` library.
- **Data Normalization**: Cleans and normalizes statuses (e.g. mapping `failed`, `failure`, `0` to `FAILURE`), strips whitespace, and labels blank usernames as `UNKNOWN`.
- **Validation Feedback**: Invalid records (e.g., malformed IP strings, unparseable dates) are excluded with transparent, user-facing error explanations.

### B. Threat Detection Engine
- **Single-IP Brute-Force Detection**: Identifies repeated login failures originating from the same source IP within a rolling time window.
- **Single-Username Targeted Attacks**: Detects rapid authentication failures concentrated against a specific user account.
- **Distributed Credential Stuffing**: Flags attacks where multiple disparate IP addresses target the same username within a tight window.
- **Overlapping Alert Deduplication**: Merges overlapping failure bursts into coherent incident sessions with start times, end times, failure counts, and detailed forensic explanations.

### C. Live Telemetry & Demo Customer Portal
- **Target Application Simulation (`demo_app.py`)**: A standalone customer web application simulating customer registration, login, and logout workflows.
- **Attack Simulation Controls**: Built-in client source IP switching (`127.0.0.1`, `198.51.100.45`, `203.0.113.10`) via UI buttons and URL query parameters for live brute-force demonstration.
- **Server-to-Server Ingestion API (`src/ingestion_api.py`)**: REST endpoints protected by shared API keys (`X-API-Key` or `Bearer` token) that ingest events into the database and feed the detection engine.

### D. Automated Application-Level IP Blacklisting
- **Sliding-Window Failure Detector (`LiveFailureDetector`)**: An in-memory, thread-safe sliding window tracking failed logins per IP over a rolling 5-minute (300-second) window.
- **Automated Blacklist Trigger**: Automatically blacklists an IP address upon reaching 5 failed attempts within 5 minutes.
- **Pre-Login Check**: Before processing credentials, the demo portal queries the Analyzer API; blacklisted IPs receive an immediate **HTTP 403 Forbidden** (*Access Denied: Your IP address is blacklisted*).
- **Safe Localhost Exemption**: Local loopback addresses (`127.0.0.1`, `::1`) are permanently exempt from automated blacklisting to prevent locking out administrators during local development.

### E. Interactive Security Dashboard (`app.py`)
- **Log Analysis Tab**: Interactive exploration of batch logs, summary KPI metrics, Plotly timeline/hourly distribution charts, detailed security alert tables, and CSV alert export.
- **Saved Reports Tab**: Persistent report management scoped to the authenticated analyst via Supabase Row Level Security. Allows saving analyses, reviewing historical reports, and safely deleting records.
- **Firewall Status Tab**: Live cloud view of all active blacklisted IPs, block reasons, severity levels, UTC timestamps, and the immutable `firewall_audit_log` trail.

---

## 3. System Architecture & Workflow

### Architecture Diagram

```mermaid
flowchart TD
    subgraph Client Application
        DemoPortal["Demo Login Portal (Port 5001)<br/>/login, /register, /portal"]
    end

    subgraph Security Gateway & Telemetry
        AuthGateway["Auth Gateway & API (Port 5000)<br/>/api/events/ingest<br/>/api/firewall/check-blacklist"]
        LiveDetector["LiveFailureDetector<br/>(Rolling 5-Min Window)"]
    end

    subgraph Security Analyst UI
        StreamlitApp["Streamlit Dashboard (Port 8501)<br/>Log Analysis | Saved Reports | Firewall Status"]
    end

    subgraph Hardened Database Layer
        direction TB
        subgraph Supabase PostgreSQL
            SecAppUser["Runtime Role: sec_app_user<br/>(Transaction Pooler :6543, SSL)"]
            SecDefiner["SECURITY DEFINER Functions<br/>Owned by sec_data_owner & sec_auth_owner"]
            RLS["Row Level Security Policies<br/>Scoped by app.current_user_id"]
            Tables["public.users<br/>public.sessions<br/>public.analysis_reports<br/>public.raw_logs<br/>public.alerts<br/>public.blocked_ips<br/>public.firewall_audit_log"]
        end
        SQLiteFallback["Local SQLite Fallback<br/>(data/security_analyzer.db)"]
    end

    DemoPortal -- "1. Pre-login Check" --> AuthGateway
    DemoPortal -- "2. Stream Events" --> AuthGateway
    AuthGateway -- "Evaluate Threshold (>= 5)" --> LiveDetector
    LiveDetector -- "Trigger Blacklist" --> SecDefiner
    SecDefiner --> Tables
    AuthGateway --> SecAppUser
    StreamlitApp --> SecAppUser
    SecAppUser --> RLS --> Tables
    SecAppUser -. "Offline Fallback" .-> SQLiteFallback
```

### Dual-Owner Database Security Model

The Supabase PostgreSQL database implements defense-in-depth through role separation:

1. **`sec_auth_owner` (NOLOGIN)**:
   - Owns identity and authentication tables: `public.users` and `public.sessions`.
   - Owns SECURITY DEFINER authentication functions (`public.auth_lookup_user`, `public.auth_register_user`, `public.auth_create_session`, `public.auth_lookup_session`, `public.auth_revoke_session`, `public.auth_revoke_all_user_sessions`).
2. **`sec_data_owner` (NOLOGIN)**:
   - Owns security intelligence tables: `public.analysis_reports`, `public.raw_logs`, `public.alerts`, `public.blocked_ips`, and `public.firewall_audit_log`.
   - Owns SECURITY DEFINER firewall functions (`public.firewall_add_blocked_ip`, `public.firewall_record_audit`).
3. **`sec_app_user` (LOGIN)**:
   - The restricted runtime application role used by Flask and Streamlit over the Supabase transaction pooler (port 6543, SSL required).
   - **Direct table access to `users` and `sessions` is 100% revoked.**
   - **Direct `INSERT`, `UPDATE`, `DELETE` access to `blocked_ips` and `firewall_audit_log` is 100% revoked.** Write operations execute exclusively through the audited `SECURITY DEFINER` functions.
   - Read access to `analysis_reports`, `raw_logs`, and `alerts` is strictly partitioned per analyst using transaction-local PostgreSQL Row Level Security:
     ```sql
     SELECT set_config('app.current_user_id', user_id, true);
     ```

---

## 4. Technologies & Tools

- **Programming Language**: Python 3.10+ (tested on Python 3.11.9)
- **Web & API Frameworks**:
  - [Streamlit](https://streamlit.io/) (Analyst UI & interactive data visualization)
  - [Flask](https://flask.palletsprojects.com/) (Auth Gateway, Ingestion API, Demo Portal)
- **Data Science & Visualization**:
  - [Pandas](https://pandas.pydata.org/) (Data validation, tabular analytics, sliding-window transformations)
  - [Plotly](https://plotly.com/python/) (Interactive time-series charts and event distribution plots)
- **Databases & Drivers**:
  - [Supabase](https://supabase.com/) (Managed PostgreSQL 15+ cloud database with Connection Pooler)
  - `psycopg2-binary` (PostgreSQL client with RealDictCursor)
  - `sqlite3` (Built-in offline local fallback)
- **Security & Cryptography**:
  - `hashlib.pbkdf2_hmac` with SHA-256 (Password verification with cryptographically random salts)
  - `secrets` (Cryptographic session token generation)
- **Testing Framework**:
  - `pytest` (107 unit, integration, and UI simulation tests)
  - `streamlit.testing.v1.AppTest` (Headless Streamlit UI integration testing)

---

## 5. Project Folder Structure

```text
Automated-Security-Log-Analyzer/
├── .env.example                               # Safe template for environment variables
├── app.py                                     # Streamlit security analyst dashboard
├── demo_app.py                                # Standalone launcher for Acme Demo Login Website
├── README.md                                  # Comprehensive documentation
├── requirements.txt                           # Python project dependencies
├── data/
│   ├── demo_portal.db                         # SQLite user database for Demo Customer Portal
│   ├── sample_ip_bruteforce.csv               # Synthetic dataset: Single-IP brute-force
│   ├── sample_malformed.csv                   # Synthetic dataset: Invalid timestamps and IPs
│   ├── sample_normal_traffic.csv              # Synthetic dataset: Baseline normal traffic
│   ├── sample_user_targeted.csv               # Synthetic dataset: Distributed account targeting
│   └── security_analyzer.db                   # Local SQLite database (offline fallback)
├── scripts/
│   ├── cleanup_supabase_migration_access.sql  # Post-migration role cleanup script
│   ├── migrate_sqlite_to_supabase.py          # Data migration script from SQLite to Supabase
│   ├── migration_phase5_firewall_functions.sql# SQL migration for SECURITY DEFINER firewall functions
│   └── setup_supabase_schema.sql              # Hardened initial schema, roles, and RLS policies
├── src/
│   ├── __init__.py                            # Package initializer
│   ├── auth.py                                # PBKDF2 hashing & session token management
│   ├── auth_gateway.py                        # Flask Auth Gateway & Ingestion API (Port 5000)
│   ├── database.py                            # Dual-backend abstraction (Supabase PostgreSQL / SQLite)
│   ├── demo_website.py                        # Acme Demo Portal implementation (Port 5001)
│   ├── detector.py                            # Batch & real-time sliding-window detection rules
│   ├── ingestion_api.py                       # REST handlers for event ingestion & blacklist checks
│   ├── synthetic_generator.py                 # Synthetic attack log generator
│   └── validator.py                           # CSV schema, IP, and timestamp validation
└── tests/
    ├── __init__.py                            # Test package initializer
    ├── test_app.py                            # Streamlit AppTest integration tests
    ├── test_auth.py                           # Password hashing and session tests
    ├── test_auth_gateway.py                   # Gateway endpoints and cookie validation tests
    ├── test_automated_blacklisting.py         # Rolling-window detection and 403 blocking tests
    ├── test_database.py                       # Database abstraction and CRUD tests
    ├── test_demo_and_ingestion.py             # Event dispatching and ingestion API tests
    ├── test_detector.py                       # Sliding-window algorithm and rule tests
    ├── test_migration_logic.py                # Supabase data migration unit tests
    ├── test_postgres_backend.py               # Supabase RLS and SECURITY DEFINER unit tests
    ├── test_synthetic_generator.py            # Log generator tests
    └── test_validator.py                      # CSV validation and parsing tests
```

---

## 6. Installation Instructions (Windows)

### Prerequisites
- **Python 3.10** or higher installed ([python.org](https://www.python.org/downloads/)). Check with `python --version`.
- **Git** installed.

### Setup Steps (PowerShell)

1. **Clone the repository and enter the directory**:
   ```powershell
   cd c:\Users\Asmi\OneDrive\Desktop\Automated-Security-Log-Analyzer
   ```

2. **Create a virtual environment**:
   ```powershell
   python -m venv .venv
   ```

3. **Activate the virtual environment**:
   ```powershell
   .venv\Scripts\Activate.ps1
   ```
   *(If prompted with an execution policy restriction, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` first).*

4. **Install required dependencies**:
   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

---

## 7. Environment Configuration

The application reads configuration from a local `.env` file, which is excluded from Git via `.gitignore`.

1. **Create your local `.env` from the template**:
   ```powershell
   copy .env.example .env
   ```

2. **Configure your settings in `.env`**:
   ```ini
   # Database Backend: 'supabase' for cloud, 'sqlite' for offline local development
   DB_BACKEND=supabase

   # Supabase Transaction Pooler URI (Port 6543, SSL Required)
   # Connects using the restricted runtime role 'sec_app_user', NEVER 'postgres'
   DATABASE_URL=postgresql://sec_app_user.[YOUR_PROJECT_REF]:[YOUR_APPLICATION_PASSWORD]@aws-0-[YOUR_REGION].pooler.supabase.com:6543/postgres?sslmode=require

   # Supabase Project Metadata (optional for REST SDK)
   SUPABASE_URL=https://[YOUR_PROJECT_REF].supabase.co
   SUPABASE_ANON_KEY=[YOUR_ANON_PUBLIC_KEY]

   # Server-to-Server Ingestion API Secret (Shared between Demo Portal & Analyzer)
   ANALYZER_INGESTION_KEY=your_secure_ingestion_api_secret_key_here

   # Analyzer API Base URL & Cold-Start Read Timeout (seconds)
   ANALYZER_API_URL=http://localhost:5000
   ANALYZER_API_TIMEOUT=45.0

   # Separate Flask Session Secret Keys (MUST remain distinct)
   SECRET_KEY=your_random_auth_gateway_secret_key_here
   DEMO_SECRET_KEY=your_separate_random_demo_secret_key_here

   # Cross-Domain Authorization-Code Handoff (Required when deploying across Render & Streamlit Cloud)
   AUTH_HANDOFF_SECRET=your_random_auth_handoff_secret_here
   STREAMLIT_URL=http://localhost:8501
   AUTH_GATEWAY_URL=http://localhost:5000
   ```

> [!IMPORTANT]
> - Never hardcode passwords or secrets in Python code.
> - Always connect using `sec_app_user`, never the administrative `postgres` superuser.
> - `sslmode=require` is enforced by `src/database.py`.
> - Keep `SECRET_KEY` (Auth Gateway) and `DEMO_SECRET_KEY` (Demo Portal) strictly separate.

---

## 8. Starting Application Services

The full system operates with three coordinated microservices running concurrently. Open **three separate PowerShell terminals** with your virtual environment activated (`.venv\Scripts\Activate.ps1`):

### Terminal 1: Authentication Gateway & Ingestion API (Port 5000)
```powershell
python -m src.auth_gateway
```
*Hosts the analyst authentication session endpoints (`/login`, `/register`, `/api/auth/exchange`) and the `/api/events/ingest` and `/api/blacklist/check` REST APIs.*

### Terminal 2: Acme Demo Customer Portal (Port 5001)
```powershell
python demo_app.py
```
*Simulates the customer-facing web application that dispatches authentication events and queries the blacklist.*

### Terminal 3: Security Analyst Dashboard (Port 8501)
```powershell
streamlit run app.py
```
*Launches the Streamlit forensic analysis and read-only application-blacklist status user interface.*

### Free Cloud Deployment (Option B: Isolated Microservices)
- **Service 1 — Render Web Service (Auth Gateway + Ingestion API)**: `gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT "src.auth_gateway:create_auth_app()"`
- **Service 2 — Render Web Service (Acme Demo Portal)**: `gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT "src.demo_website:create_demo_app()"`
- **Service 3 — Streamlit Community Cloud (`app.py`)**: Uses `AUTH_GATEWAY_URL`, `AUTH_HANDOFF_SECRET`, `DB_BACKEND=supabase`, and `DATABASE_URL` via Streamlit Secrets.
- Cross-domain sign-in exchanges a short-lived, single-use `auth_code` via `POST /api/auth/exchange` (`AUTH_HANDOFF_SECRET`) without ever exposing long-lived session tokens in the URL.

---

## 9. Application URLs & Default Accounts

| Service | Local URL | Description | Default Credentials |
|---|---|---|---|
| **Security Analyst Dashboard** | `http://localhost:8501` | Forensic log analyzer, saved reports, and firewall monitor | `sec_analyst` / *(Your configured password)* |
| **Auth Gateway & Ingestion API** | `http://localhost:5000` | REST API for event ingestion & session validation | Access via API Key or analyst session |
| **Demo Customer Portal** | `http://localhost:5001` | Target application generating live attack events | Register any test user on `/register` |

### Attack Simulation on Demo Portal:
To simulate attacks from different IP addresses without modifying network adapters, use the built-in UI buttons on `http://localhost:5001/login`:
- **Normal Traffic**: `127.0.0.1` (Permitted, exempt from automatic blocking)
- **Attacker 1**: `198.51.100.45`
- **Attacker 2**: `203.0.113.10`

---

## 10. Running Automated Tests

The test suite includes 124 automated unit, integration, and security tests.

### Run All Tests
```powershell
pytest
```

### Run Specific Test Modules
```powershell
# Detection and sliding-window rules
pytest tests/test_detector.py

# Automated blacklisting and 403 blocking
pytest tests/test_automated_blacklisting.py

# Supabase PostgreSQL backend, RLS, and SECURITY DEFINER functions
pytest tests/test_postgres_backend.py

# Demo website and event ingestion flow
pytest tests/test_demo_and_ingestion.py

# Streamlit UI integration tests
pytest tests/test_app.py
```

---

## 11. Security Features & Architecture Limitations

### Security Invariants & Defense-in-Depth
1. **Application-Level IP Blacklisting (Not Kernel/OS-Level)**:
   > [!IMPORTANT]
   > The IP blacklisting implemented in this project operates strictly at the **application level** within the web gateway and API middleware.
   > - When an IP is blacklisted, the application refuses HTTP authentication requests and responds with **HTTP 403 Forbidden**.
   > - It **does not** configure operating-system packet filters, iptables, nftables, or hardware edge firewalls (such as AWS WAF or Cloudflare).
2. **Encapsulated Data Modification**:
   - Runtime role `sec_app_user` has zero direct `INSERT`, `UPDATE`, or `DELETE` permissions on `users`, `sessions`, `blocked_ips`, and `firewall_audit_log`.
   - All state modifications occur through audited PostgreSQL `SECURITY DEFINER` functions with `search_path = ''` to prevent search-path injection.
3. **Multi-Tenant Report Isolation**:
   - Analyst reports are strictly isolated using PostgreSQL Row Level Security (RLS) policies (`reports_user_isolation`, `alerts_user_isolation`, `logs_user_isolation`). An analyst can never view or delete another analyst's reports.
4. **Credential Protection**:
   - Passwords are encrypted using PBKDF2-HMAC-SHA256 with per-user cryptographic salts.
   - Database connection strings automatically mask passwords in application logs and error messages.
5. **Fail-Fast Cloud Persistence**:
   - When configured for Supabase (`DB_BACKEND=supabase`), write failures raise sanitized `RuntimeError` exceptions rather than silently falling back to SQLite, preventing undetected split-brain states.

### Architectural Limitations
- **In-Memory Window Scope**: `LiveFailureDetector` maintains its sliding window in memory on the server process. In a distributed multi-instance deployment behind a load balancer, sliding-window state must be centralized (e.g. in Redis).
- **Client IP Resolution in Demos**: The demo portal allows simulating source IPs via headers and parameters for testing convenience. In production, client IPs must be strictly resolved from verified reverse-proxy headers (e.g., `X-Forwarded-For` from trusted upstream proxies) or `request.remote_addr`.

---

## 12. Future Improvements

1. **Distributed Sliding-Window Store**: Migrate `LiveFailureDetector` counters to a Redis cluster with key expirations for multi-server scalability.
2. **OS / Cloud WAF Integration**: Integrate background worker hooks to automatically push blacklisted IPs to cloud edge firewalls (Cloudflare API, AWS WAF) or host firewalls (`iptables` / Windows Defender Firewall API).
3. **Geo-IP & Threat Intelligence Enrichment**: Automatically enrich raw logs with MaxMind GeoLite2 geolocation data and IP reputation scores (AbuseIPDB, VirusTotal).
4. **Real-Time Webhook Notifications**: Dispatch automated alert notifications to Slack, Microsoft Teams, or PagerDuty upon detecting high-severity brute-force attacks.
5. **MFA Support**: Introduce Time-Based One-Time Password (TOTP) two-factor authentication for analyst accounts.
