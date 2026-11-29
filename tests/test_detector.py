"""
test_detector.py - Unit tests for sliding-window threat detection algorithms.
"""

from datetime import datetime, timedelta
from pathlib import Path
import pandas as pd
from src.validator import validate_and_clean_logs
from src.detector import (
    detect_ip_bruteforce,
    detect_user_targeted,
    run_all_detections,
    alerts_to_dataframe,
)


def test_normal_traffic_produces_zero_alerts():
    """Verify that benign background activity does not generate false alerts."""
    report = validate_and_clean_logs(Path("data/sample_normal_traffic.csv"))
    assert report.is_valid

    alerts = run_all_detections(report.cleaned_df, threshold=5, window_minutes=5)
    assert len(alerts) == 0, f"Expected 0 alerts for normal traffic, found {len(alerts)}"


def test_exact_threshold_detection():
    """Verify that exactly 5 failures within 5 minutes triggers an alert."""
    base = datetime(2026, 10, 29, 9, 0, 0)
    # 5 failures, each 45 seconds apart (total span: 3 minutes <= 5 minutes)
    rows = [
        {
            "timestamp": base + timedelta(seconds=i * 45),
            "source_ip": "198.51.100.99",
            "username": "user1",
            "event_type": "LOGIN",
            "status": "FAILURE",
        }
        for i in range(5)
    ]
    df = pd.DataFrame(rows)

    alerts = detect_ip_bruteforce(df, threshold=5, window_minutes=5)

    assert len(alerts) == 1
    assert alerts[0].failure_count == 5
    assert alerts[0].source_ip == "198.51.100.99"
    assert alerts[0].severity == "Medium"


def test_failures_outside_time_window_not_detected():
    """Verify that 5 failures spaced far apart (e.g. 10 minutes) do NOT trigger an alert."""
    base = datetime(2026, 10, 29, 9, 0, 0)
    # 5 failures, each 10 minutes apart (total span: 40 minutes > 5 minutes)
    rows = [
        {
            "timestamp": base + timedelta(minutes=i * 10),
            "source_ip": "198.51.100.99",
            "username": "user1",
            "event_type": "LOGIN",
            "status": "FAILURE",
        }
        for i in range(5)
    ]
    df = pd.DataFrame(rows)

    alerts = detect_ip_bruteforce(df, threshold=5, window_minutes=5)

    assert len(alerts) == 0


def test_ip_bruteforce_sample_detection():
    """Verify detection on the planted sample_ip_bruteforce dataset."""
    report = validate_and_clean_logs(Path("data/sample_ip_bruteforce.csv"))
    assert report.is_valid

    alerts = detect_ip_bruteforce(report.cleaned_df, threshold=5, window_minutes=5)

    assert len(alerts) >= 1
    # Find the planted attacker IP
    attacker_alert = next((a for a in alerts if a.source_ip == "198.51.100.45"), None)
    assert attacker_alert is not None, "Planted IP 198.51.100.45 was not detected"
    assert attacker_alert.failure_count == 10
    assert attacker_alert.severity == "High"
    assert attacker_alert.rule_name == "IP Brute-Force"


def test_distributed_username_targeting_sample_detection():
    """Verify detection on the planted sample_user_targeted dataset (Password Spraying)."""
    report = validate_and_clean_logs(Path("data/sample_user_targeted.csv"))
    assert report.is_valid

    alerts = detect_user_targeted(report.cleaned_df, threshold=5, window_minutes=5)

    assert len(alerts) >= 1
    targeted_alert = next((a for a in alerts if a.username == "clara.oswald"), None)
    assert (
        targeted_alert is not None
    ), "Planted target user 'clara.oswald' was not detected"
    assert targeted_alert.failure_count == 8
    assert targeted_alert.rule_name == "Distributed Account Targeting"
    assert "Multiple" in targeted_alert.source_ip


def test_duplicate_alert_prevention_session_clustering():
    """Verify that a single continuous burst of 10 failures generates 1 incident alert, not 6."""
    base = datetime(2026, 10, 29, 9, 0, 0)
    # 10 failures, 15 seconds apart (total duration: 135 seconds)
    rows = [
        {
            "timestamp": base + timedelta(seconds=i * 15),
            "source_ip": "198.51.100.77",
            "username": f"user_{i}",
            "event_type": "LOGIN",
            "status": "FAILURE",
        }
        for i in range(10)
    ]
    df = pd.DataFrame(rows)

    alerts = detect_ip_bruteforce(df, threshold=5, window_minutes=5)

    # Must be exactly 1 alert grouping the entire 10-event incident
    assert len(alerts) == 1
    assert alerts[0].failure_count == 10
    assert alerts[0].severity == "High"


def test_configurable_threshold_tuning():
    """Verify that users can customize the sensitivity threshold."""
    base = datetime(2026, 10, 29, 9, 0, 0)
    # 3 failures in 1 minute
    rows = [
        {
            "timestamp": base + timedelta(seconds=i * 20),
            "source_ip": "198.51.100.88",
            "username": "user1",
            "event_type": "LOGIN",
            "status": "FAILURE",
        }
        for i in range(3)
    ]
    df = pd.DataFrame(rows)

    # At default threshold=5, 3 failures does not trigger
    default_alerts = detect_ip_bruteforce(df, threshold=5, window_minutes=5)
    assert len(default_alerts) == 0

    # At sensitive threshold=3, 3 failures DOES trigger
    custom_alerts = detect_ip_bruteforce(df, threshold=3, window_minutes=5)
    assert len(custom_alerts) == 1
    assert custom_alerts[0].failure_count == 3


def test_alerts_to_dataframe_conversion():
    """Verify that alerts can be converted cleanly into a DataFrame for UI and CSV export."""
    report = validate_and_clean_logs(Path("data/sample_ip_bruteforce.csv"))
    alerts = run_all_detections(report.cleaned_df, threshold=5, window_minutes=5)

    alerts_df = alerts_to_dataframe(alerts)

    assert not alerts_df.empty
    expected_cols = [
        "Alert ID",
        "Severity",
        "Detection Rule",
        "Source IP",
        "Target User",
        "Failure Count",
        "Start Time",
        "End Time",
        "Duration",
        "Explanation",
    ]
    for col in expected_cols:
        assert col in alerts_df.columns

