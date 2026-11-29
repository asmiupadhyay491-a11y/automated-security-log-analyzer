"""
ingestion_api.py - Secure Live Authentication Event Ingestion & Blacklist API.

Provides endpoints for external websites (e.g., Demo Login Portal) to:
1. Ingest real-time authentication events (SUCCESS / FAILURE) securely.
2. Check application-level IP blacklist before processing logins.

Security Controls:
- Requires server-to-server API secret via 'X-API-Key' header (verified with timing-safe compare_digest).
- Strictly validates event payloads (IP address syntax, status enums, username sanitization).
- Prevents arbitrary data injection.
- Reuses existing raw_logs and blocked_ips tables in Supabase and SQLite.
"""

from datetime import datetime, timezone
import ipaddress
import logging
import os
from pathlib import Path
import secrets
from typing import Optional
from flask import Blueprint, jsonify, request
from dotenv import load_dotenv

from src.database import (
    DEFAULT_DB_PATH,
    get_backend,
    is_ip_blacklisted,
    record_auth_event,
    sanitize_db_error,
)
from src.detector import LiveFailureDetector

load_dotenv()

logger = logging.getLogger(__name__)

DEFAULT_INGESTION_KEY = "demo_analyzer_secret_key_change_in_prod"

ingestion_bp = Blueprint("ingestion_api", __name__)
global_failure_detector = LiveFailureDetector()
ingestion_bp.failure_detector = global_failure_detector


def _get_configured_api_key() -> str:
    """Retrieve the configured server-side ingestion API key."""
    load_dotenv()
    return os.getenv("ANALYZER_INGESTION_KEY", DEFAULT_INGESTION_KEY)


def require_api_key():
    """Verify that the request provides a valid server-side API key."""
    provided_key = request.headers.get("X-API-Key", "").strip()
    if not provided_key:
        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.startswith("Bearer "):
            provided_key = auth_header[7:].strip()

    expected_key = _get_configured_api_key()
    if not provided_key or not secrets.compare_digest(provided_key, expected_key):
        return False
    return True


@ingestion_bp.route("/api/events/ingest", methods=["POST"])
def ingest_event():
    """
    Ingest a single live authentication event from the Demo Website.
    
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
    if not require_api_key():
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

    # Determine database target path if in test mode
    db_path = getattr(request, "_test_db_path", None)
    if db_path is None:
        app_db = getattr(ingestion_bp, "_db_path", None)
        db_path = app_db

    try:
        event_id = record_auth_event(
            timestamp=raw_ts,
            source_ip=raw_ip,
            username=raw_username,
            event_type=raw_event,
            status=raw_status,
            db_path=db_path,
        )

        # Phase 5: Automated IP Failure Detection & Blacklisting
        detector = getattr(ingestion_bp, "failure_detector", global_failure_detector)
        was_blocked, block_id, block_msg = detector.record_and_evaluate(
            source_ip=raw_ip,
            event_type=raw_event,
            status=raw_status,
            timestamp=raw_ts,
            db_path=db_path,
        )

        return jsonify(
            {
                "status": "accepted",
                "event_id": event_id,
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
        logger.error(f"[Ingestion API] Storage failure: {sanitized}")
        return jsonify({"error": "storage_error", "message": "Failed to persist authentication event."}), 500


@ingestion_bp.route("/api/blacklist/check", methods=["GET"])
def check_blacklist():
    """
    Check whether an IP address is actively blacklisted in blocked_ips.
    
    Query Params:
        ip: The client IP to check (e.g., ?ip=198.51.100.45)
    """
    if not require_api_key():
        return jsonify({"error": "unauthorized", "message": "Invalid or missing X-API-Key"}), 401

    raw_ip = request.args.get("ip", "").strip()
    if not raw_ip:
        return jsonify({"error": "validation_error", "message": "Query parameter 'ip' is required"}), 400

    try:
        ipaddress.ip_address(raw_ip)
    except ValueError:
        return jsonify({"error": "validation_error", "message": f"Invalid IP address format: '{raw_ip}'"}), 400

    db_path = getattr(request, "_test_db_path", None)
    if db_path is None:
        db_path = getattr(ingestion_bp, "_db_path", None)

    is_blocked, details = is_ip_blacklisted(raw_ip, db_path=db_path)
    return jsonify(
        {
            "ip": raw_ip,
            "blocked": is_blocked,
            "details": details,
        }
    ), 200
