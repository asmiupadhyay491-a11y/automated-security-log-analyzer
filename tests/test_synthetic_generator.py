"""
test_synthetic_generator.py - Verifies that the synthetic log generator produces
valid, reproducible, and scenario-accurate CSV files.
"""

import csv
from pathlib import Path
from src.synthetic_generator import (
    LOG_COLUMNS,
    generate_all_datasets,
    generate_ip_bruteforce,
    generate_normal_traffic,
    generate_user_targeted,
    generate_malformed_dataset,
)
from datetime import datetime


def test_generator_creates_all_four_files(tmp_path: Path):
    """Ensure generate_all_datasets creates all 4 CSV files in the target directory."""
    files = generate_all_datasets(str(tmp_path))

    expected_keys = {"normal", "ip_bruteforce", "user_targeted", "malformed"}
    assert set(files.keys()) == expected_keys

    for key, path in files.items():
        assert path.exists(), f"File for {key} does not exist at {path}"
        assert path.stat().st_size > 0, f"File {path} is empty"


def test_csv_headers_match_specification(tmp_path: Path):
    """Verify that all generated CSV files have the exact required column names."""
    files = generate_all_datasets(str(tmp_path))

    for key, path in files.items():
        with open(path, mode="r", encoding="utf-8") as f:
            reader = csv.reader(f)
            header = next(reader)
            assert header == LOG_COLUMNS, f"Header mismatch in {key}: {header}"


def test_normal_traffic_characteristics():
    """Verify normal traffic contains mostly successful logins and no rapid burst."""
    base_time = datetime(2026, 10, 29, 8, 0, 0)
    events = generate_normal_traffic(base_time, count=100, seed=42)

    assert len(events) == 100
    success_count = sum(1 for e in events if e["status"] == "SUCCESS")
    # Should be at least 85% success for normal activity
    assert success_count >= 85


def test_ip_bruteforce_known_scenario():
    """Verify the IP brute-force scenario contains the planted attacker with >= 5 failures."""
    base_time = datetime(2026, 10, 29, 8, 0, 0)
    events, meta = generate_ip_bruteforce(base_time, seed=42)

    attacker_ip = meta["attacker_ip"]
    assert attacker_ip == "198.51.100.45"

    attacker_events = [e for e in events if e["source_ip"] == attacker_ip]
    assert len(attacker_events) == meta["attack_count"]
    # All attack events should be failures
    assert all(e["status"] == "FAILURE" for e in attacker_events)
    # Attack count must be >= 5 (our detection threshold)
    assert meta["attack_count"] >= 5


def test_user_targeted_known_scenario():
    """Verify the user-targeted scenario contains multiple IPs targeting a single username."""
    base_time = datetime(2026, 10, 29, 8, 0, 0)
    events, meta = generate_user_targeted(base_time, seed=42)

    target_user = meta["target_username"]
    assert target_user == "clara.oswald"

    user_events = [
        e for e in events if e["username"] == target_user and e["status"] == "FAILURE"
    ]
    assert len(user_events) >= meta["attack_count"]

    # Verify multiple distinct IPs were used in the attack
    attack_ips = {
        e["source_ip"]
        for e in events
        if e["username"] == target_user and e["status"] == "FAILURE"
    }
    assert len(attack_ips) > 1


def test_malformed_dataset_has_expected_flaws():
    """Verify that the malformed dataset contains deliberate test flaws."""
    events = generate_malformed_dataset()
    assert len(events) > 0

    has_bad_time = any(e["timestamp"] == "INVALID_TIMESTAMP_HERE" for e in events)
    has_empty_time = any(e["timestamp"] == "" for e in events)
    has_bad_ip = any(e["source_ip"] == "999.999.999.999" for e in events)
    has_empty_user = any(e["username"] == "" for e in events)

    assert has_bad_time
    assert has_empty_time
    assert has_bad_ip
    assert has_empty_user

