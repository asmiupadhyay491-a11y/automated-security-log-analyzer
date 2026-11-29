"""
test_validator.py - Comprehensive unit tests for CSV validation and data cleaning.
"""

from pathlib import Path
import pandas as pd
from src.validator import validate_and_clean_logs, REQUIRED_COLUMNS


def test_valid_csv_passes():
    """Verify that a well-formed CSV validates with 0 errors and all rows accepted."""
    normal_csv = Path("data/sample_normal_traffic.csv")
    assert normal_csv.exists(), "Sample normal traffic CSV must exist"

    report = validate_and_clean_logs(normal_csv)

    assert report.is_valid is True
    assert len(report.errors) == 0
    assert report.total_rows == 120
    assert report.accepted_rows == 120
    assert report.excluded_rows == 0
    assert not report.cleaned_df.empty
    # Columns in cleaned_df should match requirements
    for col in REQUIRED_COLUMNS:
        assert col in report.cleaned_df.columns


def test_empty_file_fails_gracefully(tmp_path: Path):
    """Verify that an empty file produces a clear error message instead of an unhandled crash."""
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")

    report = validate_and_clean_logs(empty_file)

    assert report.is_valid is False
    assert len(report.errors) > 0
    assert any("empty" in err.lower() for err in report.errors)
    assert report.accepted_rows == 0


def test_missing_required_column(tmp_path: Path):
    """Verify that omitting a mandatory column (e.g. source_ip) fails validation."""
    incomplete_csv = tmp_path / "missing_ip.csv"
    incomplete_csv.write_text(
        "timestamp,username,event_type,status\n"
        "2026-10-29 08:00:00,alex.turner,LOGIN,SUCCESS\n",
        encoding="utf-8",
    )

    report = validate_and_clean_logs(incomplete_csv)

    assert report.is_valid is False
    assert len(report.errors) > 0
    assert any("source_ip" in err for err in report.errors)


def test_malformed_csv_handling():
    """Verify that malformed records (bad timestamps, invalid IPs) are handled gracefully."""
    malformed_csv = Path("data/sample_malformed.csv")
    assert malformed_csv.exists(), "Sample malformed CSV must exist"

    report = validate_and_clean_logs(malformed_csv)

    assert report.total_rows == 7
    # 2 rows have bad or missing timestamps + 1 row has invalid IP 999.999.999.999 = 3 excluded rows
    assert report.excluded_rows == 3
    # 4 rows remain valid (or corrected)
    assert report.accepted_rows == 4
    # Ensure total auditing invariant holds
    assert report.accepted_rows + report.excluded_rows == report.total_rows

    # Verify excluded rows dataframe contains reasons
    assert not report.excluded_df.empty
    assert "exclusion_reason" in report.excluded_df.columns
    assert len(report.excluded_df) == 3


def test_blank_username_corrected():
    """Verify that empty usernames are defaulted to 'UNKNOWN' rather than discarding the event."""
    df_raw = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-29 10:00:00",
                "source_ip": "192.168.1.10",
                "username": "",  # Empty username
                "event_type": "LOGIN",
                "status": "SUCCESS",
            }
        ]
    )

    report = validate_and_clean_logs(df_raw)

    assert report.is_valid is True
    assert report.accepted_rows == 1
    assert report.corrected_rows == 1
    assert report.cleaned_df.iloc[0]["username"] == "UNKNOWN"


def test_status_normalization():
    """Verify that statuses like 'FAILED' or 'pass' normalize to 'FAILURE' / 'SUCCESS'."""
    df_raw = pd.DataFrame(
        [
            {
                "timestamp": "2026-10-29 10:00:00",
                "source_ip": "192.168.1.10",
                "username": "alex.turner",
                "event_type": "LOGIN",
                "status": "failed",
            },
            {
                "timestamp": "2026-10-29 10:01:00",
                "source_ip": "192.168.1.10",
                "username": "alex.turner",
                "event_type": "LOGIN",
                "status": "PASS",
            },
        ]
    )

    report = validate_and_clean_logs(df_raw)

    assert report.is_valid is True
    assert report.cleaned_df.iloc[0]["status"] == "FAILURE"
    assert report.cleaned_df.iloc[1]["status"] == "SUCCESS"

