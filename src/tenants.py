"""
tenants.py - Multi-Tenant Company, Membership, Website & API Key Management Layer.

Implements tenant isolation and lifecycle management aligned strictly with the
Phase 6A PostgreSQL migration schema and SQLite schema:
1. Company registration & initial owner creation.
2. Company memberships and role-based access control (owner, admin, analyst).
3. Server-side membership validation & accessible company listing.
4. Website registration, validation, listing, updates, and activation toggles.
5. Cryptographic API key generation (one-time plaintext reveal), SHA-256
   storage, key rotation, revocation, metadata projection (omitting hashes),
   and constant-shape ingestion key authentication.
"""

import hashlib
import logging
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any, Optional

from src.auth import hash_password
from src.database import (
    DEFAULT_DB_PATH,
    _sqlite_ensure_demo_website,
    _sqlite_ensure_user_company,
    get_backend,
    get_db_connection,
    get_pg_connection,
    get_utc_now_timestamp,
    sanitize_db_error,
)

logger = logging.getLogger(__name__)

VALID_COMPANY_ROLES = ("owner", "admin", "analyst")
VALID_WEBSITE_ENVIRONMENTS = ("production", "staging", "demo")
VALID_WEBSITE_STATUSES = ("active", "disabled")
API_KEY_PREFIX_TAG = "slk_live_"

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


# ==========================================
# Input Validation & API Key Crypto Helpers
# ==========================================


def validate_company_name(name: str) -> str:
    """Validate and normalize a company display name."""
    if not isinstance(name, str):
        raise ValueError("Company name must be a string.")
    clean = name.strip()
    if len(clean) < 2 or len(clean) > 150:
        raise ValueError("Company name must be between 2 and 150 characters.")
    return clean


def normalize_company_slug(slug_or_name: str) -> str:
    """Normalize and validate a URL-safe company slug (lowercase alphanumeric + hyphens)."""
    if not isinstance(slug_or_name, str):
        raise ValueError("Company slug must be a string.")
    clean = re.sub(r"[^a-z0-9]+", "-", slug_or_name.strip().lower()).strip("-")[:100]
    if not clean or len(clean) < 2 or not _SLUG_RE.match(clean):
        raise ValueError("Company slug must contain at least 2 alphanumeric characters.")
    return clean


def validate_company_role(role: str) -> str:
    """Validate company membership role against owner/admin/analyst."""
    if not isinstance(role, str):
        raise ValueError("Company role must be a string.")
    clean = role.strip().lower()
    if clean not in VALID_COMPANY_ROLES:
        raise ValueError(f"Invalid company role '{role}'. Must be one of: {', '.join(VALID_COMPANY_ROLES)}.")
    return clean


def validate_website_domain(domain: str) -> str:
    """
    Validate and normalize a website hostname/domain (optional :port).

    Rejects schemes (http://), paths (/), query strings (?), userinfo (@),
    wildcards (*), whitespace, and empty strings.
    """
    if not isinstance(domain, str):
        raise ValueError("Website domain must be a string.")
    clean = domain.strip().lower()
    if not clean or len(clean) > 255:
        raise ValueError("Website domain must be between 1 and 255 characters.")
    if any(ch.isspace() for ch in clean) or any(tok in clean for tok in ("://", "/", "?", "#", "@", "*", ";", "\\")):
        raise ValueError("Website domain must be a valid hostname (without URL scheme, path, or credentials).")

    host_part = clean
    if ":" in clean:
        parts = clean.rsplit(":", 1)
        host_part, port_str = parts[0], parts[1]
        if not port_str.isdigit():
            raise ValueError("Website domain port must be numeric.")
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            raise ValueError("Website domain port must be between 1 and 65535.")

    if not host_part or len(host_part) > 253 or host_part.endswith("."):
        raise ValueError("Invalid website hostname.")

    labels = host_part.split(".")
    if len(labels) == 1 and host_part != "localhost":
        raise ValueError("Website domain must include a valid top-level domain or 'localhost'.")
    if not all(_HOST_LABEL_RE.match(label) for label in labels):
        raise ValueError("Website domain contains invalid hostname labels.")

    return clean


def validate_website_environment(environment: str) -> str:
    """Validate website deployment environment enum."""
    if not isinstance(environment, str):
        raise ValueError("Website environment must be a string.")
    clean = environment.strip().lower()
    if clean not in VALID_WEBSITE_ENVIRONMENTS:
        raise ValueError(
            f"Invalid environment '{environment}'. Must be one of: {', '.join(VALID_WEBSITE_ENVIRONMENTS)}."
        )
    return clean


def validate_website_status(status: str) -> str:
    """Validate website status enum."""
    if not isinstance(status, str):
        raise ValueError("Website status must be a string.")
    clean = status.strip().lower()
    if clean not in VALID_WEBSITE_STATUSES:
        raise ValueError(f"Invalid website status '{status}'. Must be 'active' or 'disabled'.")
    return clean


def describe_api_key_metadata(raw_key: Optional[str]) -> dict[str, Any]:
    """Return non-secret structural metadata for safe API-key diagnostics."""
    if not isinstance(raw_key, str):
        return {
            "key_len": 0,
            "starts_with_slk_live": False,
            "has_surrounding_quotes": False,
        }
    clean = raw_key.strip()
    has_quotes = len(clean) >= 2 and (
        (clean[0] == '"' and clean[-1] == '"') or (clean[0] == "'" and clean[-1] == "'")
    )
    return {
        "key_len": len(clean),
        "starts_with_slk_live": clean.startswith(API_KEY_PREFIX_TAG),
        "has_surrounding_quotes": has_quotes,
    }


def hash_api_key(raw_key: str) -> str:
    """Return lowercase hex SHA-256 hash of a raw website API key."""
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def generate_website_api_key() -> tuple[str, str, str]:
    """
    Generate a cryptographically random website API credential.

    Returns:
        (raw_key, safe_key_prefix, sha256_hex_hash)
    """
    raw_key = f"{API_KEY_PREFIX_TAG}{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:16]
    key_hash = hash_api_key(raw_key)
    return raw_key, key_prefix, key_hash


def _is_missing_phase6_pg_schema(exc: Exception) -> bool:
    """Return True only when PostgreSQL indicates Phase 6 multi-tenant SQL hasn't been applied yet."""
    pgcode = getattr(exc, "pgcode", None)
    if pgcode in ("42883", "42P01"):
        return True
    msg = str(exc).lower()
    return "does not exist" in msg and (
        "company_list_for_current_user" in msg
        or "company_memberships" in msg
        or "public.companies" in msg
        or "public.websites" in msg
    )


def _raise_pg_tenant_error(exc: Exception, default_prefix: str) -> None:
    """Map PostgreSQL SECURITY DEFINER exceptions cleanly without exposing credentials."""
    sanitized = sanitize_db_error(exc)
    lowered = sanitized.lower()
    if "privilege" in lowered or "only a company owner" in lowered or "access denied" in lowered:
        raise PermissionError(sanitized) from exc
    if (
        "already" in lowered
        or "unique" in lowered
        or "duplicate" in lowered
        or "not found" in lowered
        or "not a member" in lowered
        or "owner" in lowered
        or "invalid" in lowered
        or "must" in lowered
    ):
        raise ValueError(sanitized) from exc
    raise RuntimeError(f"{default_prefix}: {sanitized}") from exc


# ==========================================
# 1. Company Registration & Membership Management
# ==========================================


def register_company_and_owner(
    company_name: str,
    username: str,
    email: str,
    password: str,
    company_slug: Optional[str] = None,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """
    Atomically register a new company and its initial owner user account.

    - Enforces >= 12 character password policy.
    - Prevents username/email collisions and duplicate company slugs.
    - Assigns role='owner' membership in company_memberships.
    """
    clean_company_name = validate_company_name(company_name)
    clean_slug = normalize_company_slug(company_slug if company_slug else clean_company_name)
    clean_user = (username or "").strip().lower()
    clean_email = (email or "").strip().lower()

    if not clean_user or not clean_email or not password:
        raise ValueError("Username, email, and password are required.")
    if clean_user == clean_email:
        raise ValueError("Username and email cannot be identical.")
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")

    pwd_hash, salt = hash_password(password)
    now = get_utc_now_timestamp()
    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(connection_url=connection_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT user_id, company_id
                        FROM public.auth_register_company_and_user(%s, %s, %s, %s, %s, %s, %s);
                        """,
                        (clean_company_name, clean_slug, clean_user, clean_email, pwd_hash, salt, now),
                    )
                    row = cur.fetchone()
                    user_id = int(row["user_id"])
                    company_id = int(row["company_id"])
        except Exception as e:
            sanitized = sanitize_db_error(e)
            if "already" in sanitized.lower() or "duplicate" in sanitized.lower():
                raise ValueError(sanitized) from e
            raise RuntimeError(f"Company registration failed: {sanitized}") from e
    else:
        target_path = db_path or DEFAULT_DB_PATH
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM companies WHERE LOWER(slug) = ? LIMIT 1;", (clean_slug,))
            if cursor.fetchone():
                raise ValueError(f"Company slug '{clean_slug}' is already in use.")

            cursor.execute(
                """
                SELECT 1 FROM users
                WHERE LOWER(username) = ? OR LOWER(email) = ? OR LOWER(username) = ? OR LOWER(email) = ?
                LIMIT 1;
                """,
                (clean_user, clean_user, clean_email, clean_email),
            )
            if cursor.fetchone():
                raise ValueError("Username or email is already registered.")

            try:
                cursor.execute(
                    "INSERT INTO companies (name, slug, status, created_at) VALUES (?, ?, 'active', ?);",
                    (clean_company_name, clean_slug, now),
                )
                company_id = int(cursor.lastrowid)

                cursor.execute(
                    """
                    INSERT INTO users (username, email, password_hash, salt, role, created_at)
                    VALUES (?, ?, ?, ?, 'analyst', ?);
                    """,
                    (clean_user, clean_email, pwd_hash, salt, now),
                )
                user_id = int(cursor.lastrowid)

                cursor.execute(
                    """
                    INSERT INTO company_memberships (company_id, user_id, role, created_at)
                    VALUES (?, ?, 'owner', ?);
                    """,
                    (company_id, user_id, now),
                )
            except sqlite3.IntegrityError as e:
                raise ValueError("Company slug, username, or email already exists.") from e

    return {
        "user_id": user_id,
        "username": clean_user,
        "email": clean_email,
        "company_id": company_id,
        "company_name": clean_company_name,
        "company_slug": clean_slug,
        "company_role": "owner",
        "created_at": now,
    }


def list_user_companies(
    user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
    active_company_id: Optional[int] = None,
) -> list[dict[str, Any]]:
    """
    List active companies accessible to user_id along with their membership role.

    In Supabase mode: Calls SECURITY DEFINER RPC `public.company_list_for_current_user()`
    with transaction-local `app.current_user_id`.
    """
    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=user_id,
                company_id=active_company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT company_id, name, slug, status, created_at, role
                        FROM public.company_list_for_current_user();
                        """
                    )
                    return [dict(r) for r in cur.fetchall()]
        except Exception as exc:
            if _is_missing_phase6_pg_schema(exc):
                return []
            raise

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT c.id AS company_id, c.name, c.slug, c.status, c.created_at, cm.role
            FROM companies c
            JOIN company_memberships cm ON cm.company_id = c.id
            WHERE cm.user_id = ? AND c.status = 'active'
            ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.created_at ASC, cm.id ASC;
            """,
            (int(user_id),),
        )
        return [dict(row) for row in cursor.fetchall()]


def get_user_company_membership(
    user_id: int,
    company_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Verify server-side that user_id holds an active membership in company_id."""
    if not user_id or not company_id:
        return None

    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT cm.id AS membership_id, cm.company_id, cm.user_id, cm.role, cm.created_at,
                               c.name AS company_name, c.slug AS company_slug, c.status AS company_status
                        FROM public.company_memberships cm
                        JOIN public.companies c ON c.id = cm.company_id
                        WHERE cm.company_id = %s AND cm.user_id = %s AND c.status = 'active'
                        LIMIT 1;
                        """,
                        (company_id, user_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None
        except Exception as exc:
            if _is_missing_phase6_pg_schema(exc):
                return None
            raise

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT cm.id AS membership_id, cm.company_id, cm.user_id, cm.role, cm.created_at,
                   c.name AS company_name, c.slug AS company_slug, c.status AS company_status
            FROM company_memberships cm
            JOIN companies c ON c.id = cm.company_id
            WHERE cm.company_id = ? AND cm.user_id = ? AND c.status = 'active'
            LIMIT 1;
            """,
            (int(company_id), int(user_id)),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def require_company_role(
    user_id: int,
    company_id: int,
    allowed_roles: tuple[str, ...] = VALID_COMPANY_ROLES,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """Validate that user_id belongs to active company_id and holds an allowed role."""
    membership = get_user_company_membership(
        user_id=user_id,
        company_id=company_id,
        db_path=db_path,
        connection_url=connection_url,
    )
    if not membership:
        raise PermissionError("Access denied: User does not belong to this active company.")
    if membership["role"] not in allowed_roles:
        raise PermissionError(
            f"Access denied: Requires company role in {allowed_roles}, found '{membership['role']}'."
        )
    return membership


def list_company_members(
    company_id: int,
    requesting_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> list[dict[str, Any]]:
    """List company members (omitting password hashes and salts) for verified company members."""
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=VALID_COMPANY_ROLES,
        db_path=db_path,
        connection_url=connection_url,
    )
    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT membership_id, company_id, user_id, username, email, role, created_at
                        FROM public.company_list_members(%s);
                        """,
                        (company_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]
        except Exception as e:
            _raise_pg_tenant_error(e, "Failed to list company members")

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT cm.id AS membership_id, cm.company_id, cm.user_id, u.username, u.email, cm.role, cm.created_at
            FROM company_memberships cm
            JOIN users u ON u.id = cm.user_id
            WHERE cm.company_id = ?
            ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, u.username ASC;
            """,
            (int(company_id),),
        )
        return [dict(row) for row in cursor.fetchall()]


def add_company_member(
    company_id: int,
    requesting_user_id: int,
    target_identifier: str,
    role: str = "analyst",
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """
    Add an existing user to a company with role checks.

    - Only 'owner' or 'admin' can add members.
    - Only an 'owner' can grant the 'owner' role (prevents admin privilege escalation).
    """
    actor = require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )
    clean_role = validate_company_role(role)
    if clean_role == "owner" and actor["role"] != "owner":
        raise PermissionError("Only a company owner can assign the 'owner' role.")

    clean_target = (target_identifier or "").strip().lower()
    if not clean_target:
        raise ValueError("Target username or email is required.")

    backend = get_backend(db_path)
    now = get_utc_now_timestamp()
    if backend == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT membership_id, company_id, user_id, username, email, role, created_at
                        FROM public.company_add_member(%s, %s, %s, %s);
                        """,
                        (company_id, clean_target, clean_role, now),
                    )
                    row = cur.fetchone()
                    return dict(row)
        except Exception as e:
            _raise_pg_tenant_error(e, "Failed to add company member")
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, email FROM users WHERE LOWER(username) = ? OR LOWER(email) = ? LIMIT 1;",
            (clean_target, clean_target),
        )
        target_user = cursor.fetchone()
        if not target_user:
            raise ValueError(f"User '{clean_target}' was not found.")

        target_uid = int(target_user["id"])
        cursor.execute(
            "SELECT 1 FROM company_memberships WHERE company_id = ? AND user_id = ? LIMIT 1;",
            (int(company_id), target_uid),
        )
        if cursor.fetchone():
            raise ValueError("User is already a member of this company.")

        cursor.execute(
            """
            INSERT INTO company_memberships (company_id, user_id, role, created_at)
            VALUES (?, ?, ?, ?);
            """,
            (int(company_id), target_uid, clean_role, now),
        )
        membership_id = int(cursor.lastrowid)

    return {
        "membership_id": membership_id,
        "company_id": int(company_id),
        "user_id": target_uid,
        "username": target_user["username"],
        "email": target_user["email"],
        "role": clean_role,
        "created_at": now,
    }


def update_company_member_role(
    company_id: int,
    requesting_user_id: int,
    target_user_id: int,
    new_role: str,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """Update an existing company member's role with owner-protection checks."""
    actor = require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )
    clean_role = validate_company_role(new_role)
    if clean_role == "owner" and actor["role"] != "owner":
        raise PermissionError("Only a company owner can grant the 'owner' role.")

    if get_backend(db_path) == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT membership_id, company_id, user_id, username, email, role
                        FROM public.company_update_member_role(%s, %s, %s);
                        """,
                        (company_id, int(target_user_id), clean_role),
                    )
                    row = cur.fetchone()
                    return dict(row)
        except Exception as e:
            _raise_pg_tenant_error(e, "Failed to update company member role")

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT cm.id, cm.role, u.username, u.email
            FROM company_memberships cm
            JOIN users u ON u.id = cm.user_id
            WHERE cm.company_id = ? AND cm.user_id = ?
            LIMIT 1;
            """,
            (int(company_id), int(target_user_id)),
        )
        target_row = cursor.fetchone()
        if not target_row:
            raise ValueError("Target user is not a member of this company.")

        current_role = target_row["role"]
        if current_role == "owner" and actor["role"] != "owner":
            raise PermissionError("Only a company owner can modify another owner's role.")

        if current_role == "owner" and clean_role != "owner":
            cursor.execute(
                "SELECT COUNT(*) FROM company_memberships WHERE company_id = ? AND role = 'owner';",
                (int(company_id),),
            )
            if int(cursor.fetchone()[0]) <= 1:
                raise ValueError("Company must retain at least one owner.")

        cursor.execute(
            "UPDATE company_memberships SET role = ? WHERE company_id = ? AND user_id = ?;",
            (clean_role, int(company_id), int(target_user_id)),
        )

    return {
        "membership_id": int(target_row["id"]),
        "company_id": int(company_id),
        "user_id": int(target_user_id),
        "username": target_row["username"],
        "email": target_row["email"],
        "role": clean_role,
    }


def remove_company_member(
    company_id: int,
    requesting_user_id: int,
    target_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> bool:
    """
    Remove a user from a company.

    - Only 'owner' or 'admin' can remove members.
    - 'admin' cannot remove an 'owner'.
    - The last remaining 'owner' cannot be removed.
    """
    actor = require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )

    if get_backend(db_path) == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.company_remove_member(%s, %s) AS removed;",
                        (company_id, int(target_user_id)),
                    )
                    row = cur.fetchone()
                    val = row["removed"] if isinstance(row, dict) else row[0]
                    return bool(val)
        except Exception as e:
            _raise_pg_tenant_error(e, "Failed to remove company member")

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT role FROM company_memberships WHERE company_id = ? AND user_id = ? LIMIT 1;",
            (int(company_id), int(target_user_id)),
        )
        target_row = cursor.fetchone()
        if not target_row:
            return False

        if target_row["role"] == "owner":
            if actor["role"] != "owner":
                raise PermissionError("Only a company owner can remove another owner.")
            cursor.execute(
                "SELECT COUNT(*) FROM company_memberships WHERE company_id = ? AND role = 'owner';",
                (int(company_id),),
            )
            if int(cursor.fetchone()[0]) <= 1:
                raise ValueError("Cannot remove the last remaining owner of the company.")

        cursor.execute(
            "DELETE FROM company_memberships WHERE company_id = ? AND user_id = ?;",
            (int(company_id), int(target_user_id)),
        )
        return cursor.rowcount > 0


# ==========================================
# 2. Website Management
# ==========================================


def register_website(
    company_id: int,
    requesting_user_id: int,
    name: str,
    domain: str,
    environment: str = "production",
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """Register a new website under company_id (requires owner or admin)."""
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )

    clean_name = (name or "").strip()
    if not clean_name or len(clean_name) > 150:
        raise ValueError("Website name must be between 1 and 150 characters.")
    clean_domain = validate_website_domain(domain)
    clean_env = validate_website_environment(environment)
    now = get_utc_now_timestamp()

    if get_backend(db_path) == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.website_create(%s, %s, %s, %s) AS website_id;",
                        (clean_name, clean_domain, clean_env, now),
                    )
                    row = cur.fetchone()
                    website_id = int(row["website_id"] if isinstance(row, dict) else row[0])
        except Exception as e:
            sanitized = sanitize_db_error(e)
            if "duplicate" in sanitized.lower() or "unique" in sanitized.lower():
                raise ValueError(f"Domain '{clean_domain}' is already registered under this company.") from e
            raise RuntimeError(f"Failed to register website: {sanitized}") from e
    else:
        target_path = db_path or DEFAULT_DB_PATH
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(
                    """
                    INSERT INTO websites (company_id, name, domain, environment, status, created_at)
                    VALUES (?, ?, ?, ?, 'active', ?);
                    """,
                    (int(company_id), clean_name, clean_domain, clean_env, now),
                )
                website_id = int(cursor.lastrowid)
            except sqlite3.IntegrityError as e:
                raise ValueError(f"Domain '{clean_domain}' is already registered under this company.") from e

    return {
        "id": website_id,
        "company_id": int(company_id),
        "name": clean_name,
        "domain": clean_domain,
        "environment": clean_env,
        "status": "active",
        "created_at": now,
    }


def list_company_websites(
    company_id: int,
    requesting_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> list[dict[str, Any]]:
    """List websites belonging strictly to company_id for verified company members."""
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=VALID_COMPANY_ROLES,
        db_path=db_path,
        connection_url=connection_url,
    )

    if get_backend(db_path) == "supabase":
        with get_pg_connection(
            user_id=requesting_user_id,
            company_id=company_id,
            connection_url=connection_url,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, company_id, name, domain, environment, status, created_at
                    FROM public.websites
                    WHERE company_id = %s
                    ORDER BY created_at DESC, id DESC;
                    """,
                    (company_id,),
                )
                return [dict(r) for r in cur.fetchall()]

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, company_id, name, domain, environment, status, created_at
            FROM websites
            WHERE company_id = ?
            ORDER BY created_at DESC, id DESC;
            """,
            (int(company_id),),
        )
        return [dict(row) for row in cursor.fetchall()]


def get_website_for_company(
    company_id: int,
    website_id: int,
    requesting_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Retrieve a single website strictly scoped to company_id (IDOR-safe)."""
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=VALID_COMPANY_ROLES,
        db_path=db_path,
        connection_url=connection_url,
    )

    if get_backend(db_path) == "supabase":
        with get_pg_connection(
            user_id=requesting_user_id,
            company_id=company_id,
            connection_url=connection_url,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, company_id, name, domain, environment, status, created_at
                    FROM public.websites
                    WHERE id = %s AND company_id = %s
                    LIMIT 1;
                    """,
                    (website_id, company_id),
                )
                row = cur.fetchone()
                return dict(row) if row else None

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, company_id, name, domain, environment, status, created_at
            FROM websites
            WHERE id = ? AND company_id = ?
            LIMIT 1;
            """,
            (int(website_id), int(company_id)),
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def update_website_details(
    company_id: int,
    website_id: int,
    requesting_user_id: int,
    name: Optional[str] = None,
    domain: Optional[str] = None,
    environment: Optional[str] = None,
    status: Optional[str] = None,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """
    Update mutable website details (name, domain, environment, status) under company_id.

    Website company_id ownership is strictly immutable.
    """
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )

    clean_name_arg: Optional[str] = None
    if name is not None:
        clean_name_arg = name.strip()
        if not clean_name_arg or len(clean_name_arg) > 150:
            raise ValueError("Website name must be between 1 and 150 characters.")
    clean_domain_arg = validate_website_domain(domain) if domain is not None else None
    clean_env_arg = validate_website_environment(environment) if environment is not None else None
    clean_status_arg = validate_website_status(status) if status is not None else None

    if get_backend(db_path) == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id, company_id, name, domain, environment, status, created_at
                        FROM public.website_update(%s, %s, %s, %s, %s);
                        """,
                        (
                            int(website_id),
                            clean_name_arg,
                            clean_domain_arg,
                            clean_env_arg,
                            clean_status_arg,
                        ),
                    )
                    row = cur.fetchone()
                    return dict(row)
        except Exception as e:
            _raise_pg_tenant_error(e, "Failed to update website")

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, company_id, name, domain, environment, status, created_at
            FROM websites
            WHERE id = ? AND company_id = ?
            LIMIT 1;
            """,
            (int(website_id), int(company_id)),
        )
        existing = cursor.fetchone()
        if not existing:
            raise ValueError("Website not found in the active company.")

        new_name = existing["name"]
        if name is not None:
            clean_name = name.strip()
            if not clean_name or len(clean_name) > 150:
                raise ValueError("Website name must be between 1 and 150 characters.")
            new_name = clean_name

        new_domain = validate_website_domain(domain) if domain is not None else existing["domain"]
        new_env = validate_website_environment(environment) if environment is not None else existing["environment"]
        new_status = validate_website_status(status) if status is not None else existing["status"]

        try:
            cursor.execute(
                """
                UPDATE websites
                SET name = ?, domain = ?, environment = ?, status = ?
                WHERE id = ? AND company_id = ?;
                """,
                (new_name, new_domain, new_env, new_status, int(website_id), int(company_id)),
            )
        except sqlite3.IntegrityError as e:
            raise ValueError(f"Domain '{new_domain}' conflicts with another website in this company.") from e

        return {
            "id": int(existing["id"]),
            "company_id": int(existing["company_id"]),
            "name": new_name,
            "domain": new_domain,
            "environment": new_env,
            "status": new_status,
            "created_at": existing["created_at"],
        }


def set_website_status(
    company_id: int,
    website_id: int,
    requesting_user_id: int,
    status: str,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """Activate ('active') or deactivate ('disabled') a website belonging to company_id."""
    return update_website_details(
        company_id=company_id,
        website_id=website_id,
        requesting_user_id=requesting_user_id,
        status=validate_website_status(status),
        db_path=db_path,
        connection_url=connection_url,
    )


# ==========================================
# 3. Website API Key Lifecycle
# ==========================================


def issue_website_api_key(
    company_id: int,
    website_id: int,
    requesting_user_id: int,
    label: str = "Default Key",
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """
    Generate and store a new SHA-256 hashed API key for an active website.

    Returns the plaintext `api_key` ONCE in the response dict; only `key_prefix`
    and `key_hash` are persisted.
    """
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )

    clean_label = (label or "Default Key").strip()[:100] or "Default Key"
    raw_key, key_prefix, key_hash = generate_website_api_key()
    now = get_utc_now_timestamp()

    if get_backend(db_path) == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.website_issue_api_key(%s, %s, %s, %s, %s) AS key_id;",
                        (website_id, key_prefix, key_hash, clean_label, now),
                    )
                    row = cur.fetchone()
                    key_id = int(row["key_id"] if isinstance(row, dict) else row[0])
        except Exception as e:
            sanitized = sanitize_db_error(e)
            if "not accessible" in sanitized.lower() or "privilege" in sanitized.lower():
                raise PermissionError("Website not accessible or inactive in the active company.") from e
            raise RuntimeError(f"Failed to issue website API key: {sanitized}") from e
    else:
        target_path = db_path or DEFAULT_DB_PATH
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id FROM websites WHERE id = ? AND company_id = ? AND status = 'active' LIMIT 1;",
                (int(website_id), int(company_id)),
            )
            if not cursor.fetchone():
                raise PermissionError("Website not accessible or inactive in the active company.")

            cursor.execute(
                """
                INSERT INTO website_api_keys (company_id, website_id, key_prefix, key_hash, label, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?);
                """,
                (int(company_id), int(website_id), key_prefix, key_hash, clean_label, now),
            )
            key_id = int(cursor.lastrowid)

    return {
        "key_id": key_id,
        "company_id": int(company_id),
        "website_id": int(website_id),
        "key_prefix": key_prefix,
        "label": clean_label,
        "is_active": True,
        "created_at": now,
        "api_key": raw_key,
    }


def rotate_website_api_key(
    company_id: int,
    website_id: int,
    requesting_user_id: int,
    label: str = "Rotated Key",
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> dict[str, Any]:
    """Atomically revoke all active API keys for a website and issue a fresh key (returned once)."""
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )

    clean_label = (label or "Rotated Key").strip()[:100] or "Rotated Key"
    raw_key, key_prefix, key_hash = generate_website_api_key()
    now = get_utc_now_timestamp()

    if get_backend(db_path) == "supabase":
        try:
            with get_pg_connection(
                user_id=requesting_user_id,
                company_id=company_id,
                connection_url=connection_url,
            ) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT public.website_rotate_api_key(%s, %s, %s, %s, %s) AS key_id;",
                        (website_id, key_prefix, key_hash, clean_label, now),
                    )
                    row = cur.fetchone()
                    key_id = int(row["key_id"] if isinstance(row, dict) else row[0])
        except Exception as e:
            sanitized = sanitize_db_error(e)
            if "not accessible" in sanitized.lower() or "privilege" in sanitized.lower():
                raise PermissionError("Website not accessible or inactive in the active company.") from e
            raise RuntimeError(f"Failed to rotate website API key: {sanitized}") from e
    else:
        target_path = db_path or DEFAULT_DB_PATH
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id FROM websites WHERE id = ? AND company_id = ? AND status = 'active' LIMIT 1;",
                (int(website_id), int(company_id)),
            )
            if not cursor.fetchone():
                raise PermissionError("Website not accessible or inactive in the active company.")

            cursor.execute(
                """
                UPDATE website_api_keys
                SET is_active = 0,
                    revoked_at = COALESCE(revoked_at, ?)
                WHERE website_id = ? AND company_id = ? AND is_active = 1;
                """,
                (now, int(website_id), int(company_id)),
            )
            cursor.execute(
                """
                INSERT INTO website_api_keys (company_id, website_id, key_prefix, key_hash, label, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?);
                """,
                (int(company_id), int(website_id), key_prefix, key_hash, clean_label, now),
            )
            key_id = int(cursor.lastrowid)

    return {
        "key_id": key_id,
        "company_id": int(company_id),
        "website_id": int(website_id),
        "key_prefix": key_prefix,
        "label": clean_label,
        "is_active": True,
        "created_at": now,
        "api_key": raw_key,
    }


def revoke_website_api_key(
    company_id: int,
    key_id: int,
    requesting_user_id: int,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> bool:
    """Revoke an active website API key strictly scoped to company_id."""
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=("owner", "admin"),
        db_path=db_path,
        connection_url=connection_url,
    )
    now = get_utc_now_timestamp()

    if get_backend(db_path) == "supabase":
        with get_pg_connection(
            user_id=requesting_user_id,
            company_id=company_id,
            connection_url=connection_url,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.website_revoke_api_key(%s, %s) AS revoked;",
                    (key_id, now),
                )
                row = cur.fetchone()
                val = row["revoked"] if isinstance(row, dict) else row[0]
                return bool(val)

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE website_api_keys
            SET is_active = 0, revoked_at = ?
            WHERE id = ? AND company_id = ? AND is_active = 1;
            """,
            (now, int(key_id), int(company_id)),
        )
        return cursor.rowcount > 0


def list_website_api_keys(
    company_id: int,
    requesting_user_id: int,
    website_id: Optional[int] = None,
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> list[dict[str, Any]]:
    """
    List non-secret API key metadata for company_id (optionally filtered to website_id).

    Never returns key_hash or raw api_key.
    """
    require_company_role(
        requesting_user_id,
        company_id,
        allowed_roles=VALID_COMPANY_ROLES,
        db_path=db_path,
        connection_url=connection_url,
    )

    if get_backend(db_path) == "supabase":
        with get_pg_connection(
            user_id=requesting_user_id,
            company_id=company_id,
            connection_url=connection_url,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT key_id, company_id, website_id, website_name, website_domain,
                           key_prefix, label, is_active, created_at, last_used_at, revoked_at
                    FROM public.website_list_api_keys(%s);
                    """,
                    (website_id,),
                )
                return [dict(r) for r in cur.fetchall()]

    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        query = """
            SELECT k.id AS key_id, k.company_id, k.website_id,
                   w.name AS website_name, w.domain AS website_domain,
                   k.key_prefix, k.label, k.is_active,
                   k.created_at, k.last_used_at, k.revoked_at
            FROM website_api_keys k
            JOIN websites w ON w.id = k.website_id AND w.company_id = k.company_id
            WHERE k.company_id = ?
        """
        params: list[Any] = [int(company_id)]
        if website_id is not None:
            query += " AND k.website_id = ?"
            params.append(int(website_id))
        query += " ORDER BY k.created_at DESC, k.id DESC;"

        cursor.execute(query, tuple(params))
        rows = []
        for row in cursor.fetchall():
            item = dict(row)
            item["is_active"] = bool(item["is_active"])
            rows.append(item)
        return rows


def _log_api_key_zero_rows(backend: str, key_meta: dict[str, Any]) -> None:
    """Log a clean zero-row API key lookup using non-secret structural metadata only."""
    logger.warning(
        "[Tenants] API key authentication returned 0 matching rows (backend=%s, key_len=%d, starts_with_slk_live=%s, has_surrounding_quotes=%s)",
        backend,
        key_meta["key_len"],
        key_meta["starts_with_slk_live"],
        key_meta["has_surrounding_quotes"],
    )


def _log_api_key_lookup_error(backend: str, exc: Exception) -> None:
    """Log a sanitized database/RPC exception during API key authentication."""
    logger.error(
        "[Tenants] API key authentication RPC/database error (backend=%s, exc_type=%s): %s",
        backend,
        type(exc).__name__,
        sanitize_db_error(exc),
    )


def authenticate_website_api_key(
    raw_key: Optional[str],
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """
    Authenticate an incoming raw API key against SHA-256 hashes in website_api_keys.

    Rejects missing, unknown, revoked, inactive keys, disabled websites, and suspended companies.
    Returns resolved server-side tenant metadata on success, or None on failure.
    """
    if not raw_key or not isinstance(raw_key, str) or not raw_key.strip():
        logger.warning("[Tenants] API key authentication skipped: empty key provided.")
        return None

    key_hash = hash_api_key(raw_key)
    now = get_utc_now_timestamp()
    key_meta = describe_api_key_metadata(raw_key)
    backend = get_backend(db_path)

    if backend == "supabase":
        try:
            with get_pg_connection(connection_url=connection_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT company_id, company_name, company_status,
                               website_id, website_name, website_domain, website_status,
                               owner_user_id, api_key_id
                        FROM public.api_authenticate_website_key(%s);
                        """,
                        (key_hash,),
                    )
                    row = cur.fetchone()
        except Exception as exc:
            _log_api_key_lookup_error(backend, exc)
            raise

        if not row:
            _log_api_key_zero_rows(backend, key_meta)
            return None
        return dict(row)

    target_path = db_path or DEFAULT_DB_PATH
    if not Path(target_path).exists():
        logger.warning(
            "[Tenants] API key authentication returned 0 matching rows (backend=%s, reason=db_missing)",
            backend,
        )
        return None

    try:
        with get_db_connection(target_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    c.id AS company_id,
                    c.name AS company_name,
                    c.status AS company_status,
                    w.id AS website_id,
                    w.name AS website_name,
                    w.domain AS website_domain,
                    w.status AS website_status,
                    (
                        SELECT cm.user_id
                        FROM company_memberships cm
                        WHERE cm.company_id = c.id
                        ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.id ASC
                        LIMIT 1
                    ) AS owner_user_id,
                    k.id AS api_key_id
                FROM website_api_keys k
                JOIN websites w ON w.id = k.website_id AND w.company_id = k.company_id
                JOIN companies c ON c.id = k.company_id
                WHERE k.key_hash = ?
                  AND k.is_active = 1
                  AND k.revoked_at IS NULL
                  AND w.status = 'active'
                  AND c.status = 'active'
                LIMIT 1;
                """,
                (key_hash,),
            )
            row = cursor.fetchone()
            if not row:
                _log_api_key_zero_rows(backend, key_meta)
                return None

            cursor.execute(
                "UPDATE website_api_keys SET last_used_at = ? WHERE id = ?;",
                (now, int(row["api_key_id"])),
            )
            return dict(row)
    except Exception as exc:
        _log_api_key_lookup_error(backend, exc)
        raise


def resolve_demo_website_context(
    db_path: Optional[Path | str] = None,
    connection_url: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """
    Resolve the seeded active Demo Portal website context for legacy ANALYZER_INGESTION_KEY
    transition compatibility without hardcoding a raw user_id in ingestion_api.py.
    """
    backend = get_backend(db_path)
    if backend == "supabase":
        with get_pg_connection(connection_url=connection_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT company_id, website_id, website_name, website_domain, owner_user_id
                    FROM public.api_resolve_demo_website();
                    """
                )
                row = cur.fetchone()
                return dict(row) if row else None

    now = get_utc_now_timestamp()
    target_path = db_path or DEFAULT_DB_PATH
    with get_db_connection(target_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT
                w.id AS website_id,
                w.company_id AS company_id,
                w.name AS website_name,
                w.domain AS website_domain,
                (
                    SELECT cm.user_id
                    FROM company_memberships cm
                    WHERE cm.company_id = w.company_id
                    ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.id ASC
                    LIMIT 1
                ) AS owner_user_id
            FROM websites w
            JOIN companies c ON c.id = w.company_id
            WHERE w.environment = 'demo' AND w.status = 'active' AND c.status = 'active'
            ORDER BY w.id ASC
            LIMIT 1;
            """
        )
        row = cursor.fetchone()
        if row and row["owner_user_id"] is not None:
            return dict(row)

        # Ensure initial demo company/user/website exist in fresh test SQLite databases
        company_id = _sqlite_ensure_user_company(cursor, 1, now, create_missing_user=True)
        website_id = _sqlite_ensure_demo_website(cursor, company_id, now)
        cursor.execute(
            """
            SELECT cm.user_id
            FROM company_memberships cm
            WHERE cm.company_id = ?
            ORDER BY CASE cm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, cm.id ASC
            LIMIT 1;
            """,
            (company_id,),
        )
        owner_row = cursor.fetchone()
        owner_user_id = int(owner_row["user_id"]) if owner_row else 1
        return {
            "company_id": int(company_id),
            "website_id": int(website_id),
            "owner_user_id": owner_user_id,
            "website_name": "Acme Demo Customer Portal",
            "website_domain": "security-analyzer-demo.onrender.com",
        }
