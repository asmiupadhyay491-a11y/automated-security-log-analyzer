"""
auth.py - Authentication and Persistent Session Management.

Key Security Design:
1. Password Security: Salted PBKDF2-HMAC-SHA256 with 100,000 iterations.
2. Token Security: Only SHA-256 hashes of session tokens are stored in the database.
   The raw token is only held by the user's browser in an HttpOnly cookie.
3. Lifetime: 7-day default session expiry with consistent UTC Unix epoch timestamps.
4. Immediate Revocation: Single-device logout and global multi-device revocation.
5. Timing-Attack Safe: Uses secrets.compare_digest() for hash verification.
6. Dual Backend Support:
   - Supabase Mode: Uses SECURITY DEFINER PL/pgSQL auth functions (auth_lookup_session,
     auth_create_session, auth_revoke_session, auth_revoke_all_user_sessions).
     Never queries public.users or public.sessions directly.
   - SQLite Mode: Uses parameterized local queries for offline development and testing.
"""

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets
import time
from typing import Optional
import requests

from src.database import (
    DEFAULT_DB_PATH,
    get_backend,
    get_db_connection,
    get_pg_connection,
    get_utc_now_timestamp,
)

# Session duration: 7 days in seconds (7 * 24 * 3600)
SESSION_TTL_SECONDS = 7 * 24 * 3600

# PBKDF2 Password Hashing parameters
PBKDF2_ITERATIONS = 100_000
SALT_BYTES = 16


# ==========================================
# Password Hashing & Verification
# ==========================================

def hash_password(plaintext_password: str) -> tuple[str, str]:
    """Generate a cryptographic salt and compute salted PBKDF2-HMAC-SHA256 hash.

    Returns:
        tuple[str, str]: (password_hash_hex, salt_hex)
    """
    salt = secrets.token_hex(SALT_BYTES)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        plaintext_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return key.hex(), salt


def verify_password(plaintext_password: str, stored_hash: str, salt: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash.

    Uses secrets.compare_digest() to mitigate timing attacks.
    """
    if not plaintext_password or not stored_hash or not salt:
        return False

    candidate_key = hashlib.pbkdf2_hmac(
        "sha256",
        plaintext_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    return secrets.compare_digest(candidate_key.hex(), stored_hash)


# ==========================================
# Persistent Session Token Management
# ==========================================

def _hash_token(raw_token: str) -> str:
    """Compute the SHA-256 hash of a session token."""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def create_session(
    user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> tuple[str, int]:
    """
    Generate a secure session token, store its SHA-256 hash, and return (raw_token, expires_at).

    The raw token is returned so it can be set in the user's browser cookie.
    Only the SHA-256 hash is saved to the database.
    
    In Supabase mode:
    - Calls SECURITY DEFINER function public.auth_create_session().
    - Derives user_id inside PostgreSQL from transaction-scoped app.current_user_id.
    """
    raw_token = secrets.token_hex(32)  # 256 bits of cryptographic entropy
    session_hash = _hash_token(raw_token)

    now = get_utc_now_timestamp()
    expires_at = now + SESSION_TTL_SECONDS

    backend = get_backend(db_path)

    if backend == "supabase":
        # Pass user_id so get_pg_connection executes set_config('app.current_user_id', user_id, true)
        with get_pg_connection(user_id=user_id, connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.auth_create_session(%s, %s);",
                    (session_hash, expires_at),
                )
        return raw_token, expires_at

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO sessions (session_hash, user_id, created_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, 0);
            """,
            (session_hash, user_id, now, expires_at),
        )

    return raw_token, expires_at


def validate_session(
    raw_token: Optional[str],
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict]:
    """
    Validate a raw session token against the active database backend.

    Steps:
    1. Compute SHA-256 of raw_token.
    2. Query active session where expires_at > current_utc_timestamp and revoked = False.
    3. Resolve primary active company membership context when available.
    4. Return user + company context dictionary if valid, otherwise None.
    
    In Supabase mode: Calls SECURITY DEFINER function public.auth_lookup_session_with_company().
    """
    if not raw_token or not isinstance(raw_token, str) or not raw_token.strip():
        return None

    session_hash = _hash_token(raw_token)
    backend = get_backend(db_path)

    if backend == "supabase":
        with get_pg_connection(connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT user_id, username, email, role, expires_at,
                           company_id, company_name, company_slug, company_role
                    FROM public.auth_lookup_session_with_company(%s);
                    """,
                    (session_hash,),
                )
                row = cur.fetchone()
                if not row:
                    return None

                return {
                    "id": row["user_id"],
                    "username": row["username"],
                    "email": row["email"],
                    "role": row["role"],
                    "expires_at": row["expires_at"],
                    "company_id": row.get("company_id"),
                    "company_name": row.get("company_name"),
                    "company_slug": row.get("company_slug"),
                    "company_role": row.get("company_role"),
                }

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    now = get_utc_now_timestamp()
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT u.id, u.username, u.email, u.role, s.expires_at
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_hash = ? AND s.revoked = 0 AND s.expires_at > ?;
            """,
            (session_hash, now),
        )
        row = cursor.fetchone()
        if not row:
            return None

        user_dict = {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
            "expires_at": row["expires_at"],
            "company_id": None,
            "company_name": None,
            "company_slug": None,
            "company_role": None,
        }

        cursor.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'company_memberships' LIMIT 1;"
        )
        if cursor.fetchone():
            cursor.execute(
                """
                SELECT cm.company_id, c.name AS company_name, c.slug AS company_slug, cm.role AS company_role
                FROM company_memberships cm
                JOIN companies c ON c.id = cm.company_id
                WHERE cm.user_id = ? AND c.status = 'active'
                ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.created_at ASC, cm.id ASC
                LIMIT 1;
                """,
                (row["id"],),
            )
            comp_row = cursor.fetchone()
            if comp_row:
                user_dict["company_id"] = comp_row["company_id"]
                user_dict["company_name"] = comp_row["company_name"]
                user_dict["company_slug"] = comp_row["company_slug"]
                user_dict["company_role"] = comp_row["company_role"]

        return user_dict


def revoke_session(
    raw_token: str,
    db_path: Optional[Path | str] = None,
    user_id: Optional[int] = None,
    connection_url: Optional[str] = None,
) -> bool:
    """
    Revoke a session immediately upon user logout.
    
    In Supabase mode:
    - Resolves user_id if not provided via lookup.
    - Sets transaction-scoped app.current_user_id.
    - Calls SECURITY DEFINER function public.auth_revoke_session().
    """
    if not raw_token or not isinstance(raw_token, str):
        return False

    session_hash = _hash_token(raw_token)
    backend = get_backend(db_path)

    if backend == "supabase":
        resolved_user_id = user_id
        if resolved_user_id is None:
            user = validate_session(raw_token, db_path=db_path, connection_url=connection_url)
            if not user:
                return False
            resolved_user_id = user["id"]

        with get_pg_connection(user_id=resolved_user_id, connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.auth_revoke_session(%s);",
                    (session_hash,),
                )
                row = cur.fetchone()
                val = row["auth_revoke_session"] if isinstance(row, dict) else row[0]
                return bool(val)

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE session_hash = ?;", (session_hash,))
        return cursor.rowcount > 0


def revoke_all_user_sessions(
    user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> int:
    """
    Revoke all active sessions for a user (e.g., security reset / log out of all devices).
    
    In Supabase mode: Calls SECURITY DEFINER function public.auth_revoke_all_user_sessions()
    with transaction-scoped app.current_user_id.
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        with get_pg_connection(user_id=user_id, connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT public.auth_revoke_all_user_sessions();")
                row = cur.fetchone()
                val = row["auth_revoke_all_user_sessions"] if isinstance(row, dict) else row[0]
                return int(val)

    # SQLite Mode
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE user_id = ?;", (user_id,))
        return cursor.rowcount


def purge_expired_sessions(
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> int:
    """
    Delete all expired sessions from the database.
    
    In Supabase mode: Expired sessions are filtered dynamically during validation;
    direct table DELETE is not permitted for sec_app_user, returning 0.
    """
    backend = get_backend(db_path)
    if backend == "supabase":
        return 0

    # SQLite Mode
    now = get_utc_now_timestamp()
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE expires_at <= ?;", (now,))
        return cursor.rowcount


def exchange_authorization_code(
    auth_code: str,
    auth_gateway_url: str,
    handoff_secret: str,
    timeout: tuple[float, float] = (5.0, 45.0),
) -> tuple[Optional[str], Optional[str]]:
    """
    Exchange a short-lived, single-use authorization code for an analyst session token
    over a back-channel HTTPS POST request to the Auth Gateway.

    Returns:
        (session_token, error_message)
    """
    if not auth_code or not isinstance(auth_code, str) or not auth_code.strip():
        return None, "Missing authorization code."
    if not handoff_secret or not isinstance(handoff_secret, str) or not handoff_secret.strip():
        return None, "Authorization handoff secret is not configured."

    endpoint = f"{auth_gateway_url.rstrip('/')}/api/auth/exchange"
    headers = {"X-API-Key": handoff_secret.strip(), "Content-Type": "application/json"}
    payload = {"code": auth_code.strip()}

    try:
        resp = requests.post(endpoint, json=payload, headers=headers, timeout=timeout)
        if resp.status_code in (502, 503, 504):
            # Single retry for Render free-tier container cold-start wakeups
            time.sleep(1.5)
            resp = requests.post(endpoint, json=payload, headers=headers, timeout=timeout)
        if resp.status_code == 200:
            token = (resp.json() or {}).get("session_token")
            if isinstance(token, str) and token.strip():
                return token.strip(), None
            return None, "Auth Gateway returned an invalid session response."
        return None, "Sign-in verification failed or expired. Please sign in again."
    except requests.exceptions.Timeout:
        return None, "Auth Gateway timed out while waking up. Please wait ~50 seconds and sign in again."
    except Exception:
        return None, "Could not reach Auth Gateway to complete sign-in."


def switch_active_company_context(
    session_token: str,
    company_id: int,
    auth_gateway_url: Optional[str] = None,
    db_path: Optional[Path | str] = None,
    timeout: tuple[float, float] = (2.0, 8.0),
) -> tuple[Optional[dict], Optional[str]]:
    """
    Validate company membership server-side and switch active company via Auth Gateway.

    Flow:
    1. Validate session_token and verify active DB membership for (user_id, company_id).
    2. Invoke POST /api/companies/switch on the Auth Gateway using the session cookie.
    3. Strictly fail closed if Auth Gateway returns 401/403 or DB membership check fails.
    """
    user = validate_session(session_token, db_path=db_path)
    if not user:
        return None, "Session expired or invalid. Please sign in again."

    from src.tenants import get_user_company_membership

    membership = get_user_company_membership(user["id"], int(company_id), db_path=db_path)
    if not membership:
        return None, "Access denied: You do not belong to the requested company."

    verified_company = {
        "company_id": membership["company_id"],
        "name": membership["company_name"],
        "slug": membership["company_slug"],
        "status": membership["company_status"],
        "role": membership["role"],
    }

    if auth_gateway_url and auth_gateway_url.strip():
        endpoint = f"{auth_gateway_url.rstrip('/')}/api/companies/switch"
        try:
            resp = requests.post(
                endpoint,
                json={"company_id": int(company_id)},
                cookies={"session_token": session_token.strip()},
                timeout=timeout,
            )
            if resp.status_code == 200:
                gw_company = (resp.json() or {}).get("active_company")
                if isinstance(gw_company, dict) and gw_company.get("company_id") == int(company_id):
                    return gw_company, None
            elif resp.status_code in (401, 403):
                return None, "Company switch rejected by authentication gateway."
        except requests.exceptions.RequestException:
            # Gateway unavailable (e.g. standalone Streamlit process/offline unit test); DB check already passed.
            pass

    return verified_company, None
