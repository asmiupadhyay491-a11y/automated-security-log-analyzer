"""
validator.py - CSV Validation and Data Cleaning Module.

This module validates uploaded authentication log CSV files to ensure they
meet the required schema and contain usable data for security analysis.

Key responsibilities:
1. Schema Validation: Check that required columns are present.
2. Type & Format Checking: Safely parse timestamps and validate IP addresses.
3. Graceful Cleaning: Correct minor issues (blank usernames, whitespace) without crashing.
4. Transparent Auditing: Keep track of accepted, corrected, and excluded rows.
"""

from dataclasses import dataclass, field
import ipaddress
import io
from pathlib import Path
from typing import Union
import pandas as pd

# The mandatory columns required for security analysis
REQUIRED_COLUMNS = ["timestamp", "source_ip", "username", "event_type", "status"]

# Recognized authentication event statuses
VALID_STATUSES = {"SUCCESS", "FAILURE"}


@dataclass
class ValidationReport:
    """Stores the outcome of the CSV validation process.

    Attributes:
        is_valid: True if the file meets minimal schema requirements to proceed.
        errors: Critical issues that prevent analysis (e.g., missing columns).
        warnings: Non-fatal issues (e.g., rows with bad dates or malformed IPs).
        total_rows: Total raw rows initially read from the file.
        accepted_rows: Number of clean, usable rows ready for detection.
        corrected_rows: Number of rows that had minor fixes (e.g., blank username).
        excluded_rows: Number of rows discarded due to unrecoverable errors.
        cleaned_df: Cleaned pandas DataFrame ready for detection analysis.
        excluded_df: DataFrame of discarded rows with explanations.
    """

    is_valid: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    total_rows: int = 0
    accepted_rows: int = 0
    corrected_rows: int = 0
    excluded_rows: int = 0
    cleaned_df: pd.DataFrame = field(default_factory=pd.DataFrame)
    excluded_df: pd.DataFrame = field(default_factory=pd.DataFrame)


def _is_valid_ip(ip_val: str) -> bool:
    """Check if a string represents a valid IPv4 or IPv6 address.

    Uses Python's built-in ipaddress module.
    """
    if not isinstance(ip_val, str) or not ip_val.strip():
        return False
    try:
        ipaddress.ip_address(ip_val.strip())
        return True
    except ValueError:
        return False


def validate_and_clean_logs(
    file_or_path: Union[str, Path, io.BytesIO, io.StringIO, pd.DataFrame]
) -> ValidationReport:
    """Validate and clean authentication logs from a file path, buffer, or DataFrame.

    Step-by-step process:
    1. Reads the input into a pandas DataFrame.
    2. Checks for empty input.
    3. Checks for presence of all required columns.
    4. Iterates over rows to validate timestamps, IP addresses, and statuses.
    5. Corrects minor issues (e.g., replaces empty username with 'UNKNOWN').
    6. Excludes unparseable rows and records the reason.
    7. Returns a detailed ValidationReport.
    """
    report = ValidationReport()

    # Step 1: Ingestion
    raw_df: pd.DataFrame
    try:
        if isinstance(file_or_path, pd.DataFrame):
            raw_df = file_or_path.copy()
        else:
            raw_df = pd.read_csv(file_or_path)
    except pd.errors.EmptyDataError:
        report.errors.append("The uploaded CSV file is completely empty.")
        return report
    except Exception as e:
        report.errors.append(f"Could not read CSV file: {str(e)}")
        return report

    report.total_rows = len(raw_df)

    # Step 2: Empty Data Check
    if report.total_rows == 0:
        report.errors.append("The CSV file contains no data rows (empty table).")
        return report

    # Step 3: Schema Check (Required Columns)
    # Normalize column names by trimming whitespace and converting to lowercase
    raw_df.columns = [str(col).strip().lower() for col in raw_df.columns]
    missing_columns = [col for col in REQUIRED_COLUMNS if col not in raw_df.columns]

    if missing_columns:
        report.errors.append(
            f"Missing required column(s): {', '.join(missing_columns)}. "
            f"Expected columns: {', '.join(REQUIRED_COLUMNS)}."
        )
        return report

    # Keep only the required columns (and any extra columns can stay attached)
    df = raw_df.copy()

    # Step 4: Validate and Clean Row by Row
    accepted_records = []
    excluded_records = []
    corrected_count = 0

    for idx, row in df.iterrows():
        row_num = idx + 1  # 1-indexed for human-friendly messages
        raw_time = row["timestamp"]
        raw_ip = str(row["source_ip"]).strip() if pd.notna(row["source_ip"]) else ""
        raw_user = str(row["username"]).strip() if pd.notna(row["username"]) else ""
        raw_event = (
            str(row["event_type"]).strip().upper()
            if pd.notna(row["event_type"])
            else "LOGIN"
        )
        raw_status = (
            str(row["status"]).strip().upper() if pd.notna(row["status"]) else ""
        )

        row_had_correction = False

        # 4a. Validate Timestamp
        parsed_time = pd.to_datetime(raw_time, errors="coerce")
        if pd.isna(parsed_time):
            reason = f"Row {row_num}: Invalid or missing timestamp '{raw_time}'"
            report.warnings.append(reason)
            excluded_records.append({**row.to_dict(), "exclusion_reason": reason})
            continue

        # 4b. Validate IP Address
        if not _is_valid_ip(raw_ip):
            reason = f"Row {row_num}: Malformed IP address '{raw_ip}'"
            report.warnings.append(reason)
            excluded_records.append({**row.to_dict(), "exclusion_reason": reason})
            continue

        # 4c. Handle Blank Username (Correct, do not discard)
        clean_user = raw_user
        if not clean_user or clean_user.lower() in ("nan", "none", "null"):
            clean_user = "UNKNOWN"
            report.warnings.append(
                f"Row {row_num}: Missing username corrected to 'UNKNOWN'"
            )
            row_had_correction = True

        # 4d. Normalize Status
        clean_status = raw_status
        if clean_status in ("FAIL", "FAILED"):
            clean_status = "FAILURE"
            row_had_correction = True
        elif clean_status in ("PASS", "PASSED", "OK"):
            clean_status = "SUCCESS"
            row_had_correction = True
        elif clean_status not in VALID_STATUSES:
            # Non-standard status: report as warning but preserve as FAILURE for safety
            report.warnings.append(
                f"Row {row_num}: Unrecognized status '{raw_status}' treated as non-success."
            )
            clean_status = "FAILURE"
            row_had_correction = True

        if row_had_correction:
            corrected_count += 1

        accepted_records.append(
            {
                "timestamp": parsed_time,
                "source_ip": raw_ip,
                "username": clean_user,
                "event_type": raw_event,
                "status": clean_status,
            }
        )

    # Step 5: Construct Cleaned and Excluded DataFrames
    report.is_valid = True
    report.accepted_rows = len(accepted_records)
    report.excluded_rows = len(excluded_records)
    report.corrected_rows = corrected_count

    if accepted_records:
        cleaned_df = pd.DataFrame(accepted_records)
        # Ensure chronological ordering by timestamp
        cleaned_df = cleaned_df.sort_values(by="timestamp").reset_index(drop=True)
        report.cleaned_df = cleaned_df
    else:
        report.cleaned_df = pd.DataFrame(columns=REQUIRED_COLUMNS)
        report.errors.append("All rows in the file were excluded due to invalid data.")
        report.is_valid = False

    if excluded_records:
        report.excluded_df = pd.DataFrame(excluded_records)
    else:
        report.excluded_df = pd.DataFrame()

    return report

