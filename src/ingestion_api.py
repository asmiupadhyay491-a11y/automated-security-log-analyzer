"""
ingestion_api.py - Multi-Tenant Live Authentication Event Ingestion & Blacklist API.

Provides endpoints for external customer websites (and the Demo Login Portal) to:
1. Ingest real-time authentication events (SUCCESS / FAILURE) isolated per website & company.
2. Check application-level IP blacklist scoped to the authenticated website.

Security Controls:
- Authenticates incoming X-API-Key (or Bearer token) against SHA-256 hashes in website_api_keys.
- Resolves company_id, website_id, and owner_user_id strictly server-side from the credential;
  any client-supplied company_id, website_id, or user_id is ignored.
- Rejects invalid, revoked, inactive, disabled-website, or suspended-company credentials cleanly.
- Keys failure detection and blacklist state by (website_id, ip_address).
- Returns generic sanitized error messages on failures without leaking internal details.
"""

from datetime import datetime, timezone
import ipaddress
import logging
import os
from pathlib import Path
import secrets
from typing import Any, Optional
from flask import Blueprint, jsonify, request
from dotenv import load_dotenv

from src.database import (
    get_backend,
    is_ip_blacklisted,
    record_auth_event,
    sanitize_db_error,
)
from src.detector import LiveFailureDetector
from src.tenants import (
    authenticate_website_api_key,
    describe_api_key_metadata,
    resolve_demo_website_context,
)

load_dotenv()

logger = logging.getLogger(__name__)

DEFAULT_INGESTION_KEY = "demo_analyzer_secret_key_change_in_prod"

ingestion_bp = Blueprint("ingestion_api", __name__)
global_failure_detector = LiveFailureDetector()
ingestion_bp.failure_detector = global_failure_detector


def _get_configured_api_key() -> str:
    """Retrieve the configured legacy demo portal ingestion key."""
    load_dotenv()
    return os.getenv("ANALYZER_INGESTION_KEY", DEFAULT_INGESTION_KEY)


def _extract_provided_api_key() -> str:
    """Extract raw API key from X-API-Key or Authorization Bearer header."""
    provided_key = request.headers.get("X-API-Key", "").strip()
    if not provided_key:
        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.startswith("Bearer "):
            provided_key = auth_header[7:].strip()
    return provided_key


def _resolve_db_path() -> Optional[Path | str]:
    """Resolve optional test SQLite db_path bound to request or blueprint."""
    db_path = getattr(request, "_test_db_path", None)
    if db_path is None:
        db_path = getattr(ingestion_bp, "_db_path", None)
    return db_path


def authenticate_ingestion_request(db_path: Optional[Path | str] = None) -> Optional[dict[str, Any]]:
    """
    Authenticate incoming API key and resolve server-side tenant scope.

    Resolution order:
    1. Look up SHA-256(provided_key) in active website_api_keys joined with active website/company.
    2. If no per-website key matched and legacy demo key compatibility is enabled
       (ALLOW_LEGACY_INGESTION_KEY != 'false'), verify ANALYZER_INGESTION_KEY via timing-safe
       compare_digest and resolve the seeded Demo Portal website from DB.
    """
    raw_x_api_key = request.headers.get("X-API-Key")
    x_api_key_present = raw_x_api_key is not None and bool(raw_x_api_key.strip())
    x_api_key_len = len(raw_x_api_key.strip()) if raw_x_api_key is not None else 0

    provided_key = _extract_provided_api_key()
    if not provided_key:
        logger.warning(
            "[Ingestion API] Authentication failed (401) on %s: x_api_key_present=%s, x_api_key_len=%d, extracted_key_len=0",
            request.path,
            x_api_key_present,
            x_api_key_len,
        )
        return None

    tenant = authenticate_website_api_key(provided_key, db_path=db_path)
    if tenant:
        return tenant

    allow_legacy = os.getenv("ALLOW_LEGACY_INGESTION_KEY", "true").lower().strip() != "false"
    expected_legacy_key = _get_configured_api_key()
    if allow_legacy and expected_legacy_key and secrets.compare_digest(provided_key, expected_legacy_key):
        return resolve_demo_website_context(db_path=db_path)

    key_meta = describe_api_key_metadata(provided_key)
    logger.warning(
        "[Ingestion API] Authentication failed (401) on %s: x_api_key_present=%s, x_api_key_len=%d, "
        "extracted_key_len=%d, starts_with_slk_live=%s, has_surrounding_quotes=%s, allow_legacy=%s, backend=%s",
        request.path,
        x_api_key_present,
        x_api_key_len,
        key_meta["key_len"],
        key_meta["starts_with_slk_live"],
        key_meta["has_surrounding_quotes"],
        allow_legacy,
        get_backend(db_path),
    )
    return None


@ingestion_bp.route("/api/events/ingest", methods=["POST"])
def ingest_event():
    """
    Ingest a single live authentication event from a registered website.

    Expected JSON Payload:
    {
        "timestamp": "2026-11-20 14:00:00",  (optional, defaults to current UTC)
        "source_ip": "198.51.100.45",         (required, valid IPv4/IPv6)
        "username": "alice",                  (required, 1-100 chars)
        "event_type": "LOGIN",                (optional, default 'LOGIN')
        "status": "SUCCESS" | "FAILURE",      (required)
        "metadata": {}                        (optional)
    }
    """
    db_path = _resolve_db_path()
    try:
        tenant = authenticate_ingestion_request(db_path=db_path)
    except Exception as e:
        logger.error("[Ingestion API] Authentication lookup error: %s", sanitize_db_error(e))
        return jsonify({"error": "auth_error", "message": "Unable to verify API credentials."}), 500

    if not tenant:
        return jsonify({"error": "unauthorized", "message": "Invalid or missing X-API-Key"}), 401

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "invalid_payload", "message": "Request body must be valid JSON"}), 400

    # 1. Validate source_ip
    raw_ip = str(data.get("source_ip", "")).strip()
    if not raw_ip:
        return jsonify({"error": "validation_error", "message": "Field 'source_ip' is required"}), 400
    try:
        ipaddress.ip_address(raw_ip)
    except ValueError:
        return jsonify({"error": "validation_error", "message": f"Invalid IP address format: '{raw_ip}'"}), 400

    # 2. Validate username
    raw_username = str(data.get("username", "")).strip()
    if not raw_username:
        return jsonify({"error": "validation_error", "message": "Field 'username' is required"}), 400
    if len(raw_username) > 100:
        return jsonify({"error": "validation_error", "message": "Username cannot exceed 100 characters"}), 400

    # 3. Validate status
    raw_status = str(data.get("status", "")).strip().upper()
    if raw_status not in ("SUCCESS", "FAILURE"):
        return jsonify({"error": "validation_error", "message": "Field 'status' must be 'SUCCESS' or 'FAILURE'"}), 400

    # 4. Event type
    raw_event = str(data.get("event_type", "LOGIN")).strip().upper()
    if not raw_event or len(raw_event) > 50:
        raw_event = "LOGIN"

    # 5. Timestamp validation/generation
    raw_ts = str(data.get("timestamp", "")).strip()
    if not raw_ts:
        raw_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    # Tenant scope comes strictly from authenticated key (never from request payload)
    company_id = int(tenant["company_id"])
    website_id = int(tenant["website_id"])
    owner_user_id = int(tenant["owner_user_id"])

    try:
        event_id = record_auth_event(
            timestamp=raw_ts,
            source_ip=raw_ip,
            username=raw_username,
            event_type=raw_event,
            status=raw_status,
            user_id=owner_user_id,
            db_path=db_path,
            company_id=company_id,
            website_id=website_id,
        )

        # Automated per-website IP failure detection & 60-minute blacklisting
        detector = getattr(ingestion_bp, "failure_detector", global_failure_detector)
        was_blocked, block_id, block_msg = detector.record_and_evaluate(
            source_ip=raw_ip,
            event_type=raw_event,
            status=raw_status,
            timestamp=raw_ts,
            db_path=db_path,
            requesting_user_id=owner_user_id,
            company_id=company_id,
            website_id=website_id,
        )

        return jsonify(
            {
                "status": "accepted",
                "event_id": event_id,
                "company_id": company_id,
                "website_id": website_id,
                "timestamp": raw_ts,
                "source_ip": raw_ip,
                "username": raw_username,
                "event_status": raw_status,
                "blacklisted": was_blocked,
                "blacklist_reason": block_msg if was_blocked else None,
            }
        ), 201
    except Exception as e:
        sanitized = sanitize_db_error(e)
        logger.error("[Ingestion API] Storage failure: %s", sanitized)
        return jsonify({"error": "storage_error", "message": "Failed to persist authentication event."}), 500


@ingestion_bp.route("/api/blacklist/check", methods=["GET"])
def check_blacklist():
    """
    Check whether an IP address is actively blacklisted for the authenticated website.

    Query Params:
        ip: The client IP to check (e.g., ?ip=198.51.100.45)
    """
    db_path = _resolve_db_path()
    try:
        tenant = authenticate_ingestion_request(db_path=db_path)
    except Exception as e:
        logger.error("[Ingestion API] Authentication lookup error: %s", sanitize_db_error(e))
        return jsonify({"error": "auth_error", "message": "Unable to verify API credentials."}), 500

    if not tenant:
        return jsonify({"error": "unauthorized", "message": "Invalid or missing X-API-Key"}), 401

    raw_ip = request.args.get("ip", "").strip()
    if not raw_ip:
        return jsonify({"error": "validation_error", "message": "Query parameter 'ip' is required"}), 400

    try:
        ipaddress.ip_address(raw_ip)
    except ValueError:
        return jsonify({"error": "validation_error", "message": f"Invalid IP address format: '{raw_ip}'"}), 400

    company_id = int(tenant["company_id"])
    website_id = int(tenant["website_id"])
    owner_user_id = int(tenant["owner_user_id"])

    try:
        is_blocked, details = is_ip_blacklisted(
            raw_ip,
            requesting_user_id=owner_user_id,
            db_path=db_path,
            company_id=company_id,
            website_id=website_id,
        )
        return jsonify(
            {
                "ip": raw_ip,
                "company_id": company_id,
                "website_id": website_id,
                "blocked": is_blocked,
                "details": details,
            }
        ), 200
    except Exception as e:
        logger.error("[Ingestion API] Blacklist check failure: %s", sanitize_db_error(e))
        return jsonify({"error": "storage_error", "message": "Failed to query blacklist status."}), 500
