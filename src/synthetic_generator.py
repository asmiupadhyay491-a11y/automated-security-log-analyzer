"""
synthetic_generator.py - Generates realistic, synthetic security logs for testing.

This script creates synthetic (fake) authentication logs in CSV format.
No real user data or actual IP addresses are used.

RFC 5737 reserved documentation IP blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
and private IP ranges (10.0.0.0/8, 192.168.1.0/24) are used to ensure safe, ethical data.

Datasets generated:
1. sample_normal_traffic.csv  : Typical benign activity (high success rate, no bursts).
2. sample_ip_bruteforce.csv   : Includes a high-frequency failed login burst from an IP.
3. sample_user_targeted.csv   : Multiple distinct IPs targeting the same username (password spraying).
4. sample_malformed.csv       : Includes corrupted timestamps, invalid IPs, missing columns for validator testing.
"""

import csv
from datetime import datetime, timedelta
from pathlib import Path
import random

# Standard schema required by the Automated Security Log Analyzer
LOG_COLUMNS = ["timestamp", "source_ip", "username", "event_type", "status"]

# Common synthetic pool of users and IP addresses
FICTIONAL_USERS = [
    "alex.turner",
    "beatrice.vance",
    "clara.oswald",
    "david.noble",
    "elena.rostova",
    "fiona.gallagher",
    "george.clark",
    "hannah.abbott",
]

NORMAL_IPS = [
    "192.168.1.15",
    "192.168.1.24",
    "192.168.1.55",
    "10.0.0.42",
    "10.0.0.88",
    "172.16.5.12",
    "172.16.5.30",
]


def _format_time(dt: datetime) -> str:
    """Format datetime object into standard ISO-like string YYYY-MM-DD HH:MM:SS."""
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def generate_normal_traffic(
    start_time: datetime, count: int = 120, seed: int = 42
) -> list[dict]:
    """Generate typical, benign login events over several hours.

    Characteristics:
    - ~95% SUCCESS rate.
    - Failures are scattered randomly (e.g. occasional typo).
    - No single IP or user has >= 5 failures within any 5-minute window.
    """
    random.seed(seed)
    events = []
    current_time = start_time

    for _ in range(count):
        # Time progresses forward by 30 to 180 seconds between typical events
        current_time += timedelta(seconds=random.randint(30, 180))
        user = random.choice(FICTIONAL_USERS)
        ip = random.choice(NORMAL_IPS)

        # 95% chance of success, 5% accidental failure
        status = "SUCCESS" if random.random() < 0.95 else "FAILURE"

        events.append(
            {
                "timestamp": _format_time(current_time),
                "source_ip": ip,
                "username": user,
                "event_type": "LOGIN",
                "status": status,
            }
        )

    return events


def generate_ip_bruteforce(
    start_time: datetime, seed: int = 42
) -> tuple[list[dict], dict]:
    """Generate normal background traffic combined with an IP-based brute-force attack.

    Known Scenario:
    - Attacker IP: 198.51.100.45
    - Attack window: ~3 minutes
    - Attack attempts: 10 consecutive failed logins within 180 seconds.
    - Target: Multiple usernames (dictionary attack).
    """
    random.seed(seed)
    # Start with benign background traffic
    events = generate_normal_traffic(start_time, count=80, seed=seed)

    # Inject the brute-force attack starting at minute 30
    attack_start = start_time + timedelta(minutes=30)
    attacker_ip = "198.51.100.45"
    attack_usernames = ["admin", "root", "alex.turner", "administrator", "service_acc"]

    attack_events = []
    current_time = attack_start
    attack_count = 10

    for i in range(attack_count):
        # Rapid attempts: every 15-20 seconds
        current_time += timedelta(seconds=random.randint(15, 20))
        target_user = attack_usernames[i % len(attack_usernames)]
        attack_events.append(
            {
                "timestamp": _format_time(current_time),
                "source_ip": attacker_ip,
                "username": target_user,
                "event_type": "LOGIN",
                "status": "FAILURE",
            }
        )

    # Combine background events and attack events, then sort chronologically
    all_events = events + attack_events
    all_events.sort(key=lambda x: x["timestamp"])

    metadata = {
        "attacker_ip": attacker_ip,
        "attack_start": _format_time(attack_start),
        "attack_count": attack_count,
        "expected_detection": "IP Brute Force (>= 5 failures in 5 min)",
    }
    return all_events, metadata


def generate_user_targeted(
    start_time: datetime, seed: int = 42
) -> tuple[list[dict], dict]:
    """Generate traffic where multiple IPs target a single high-value user account.

    Known Scenario:
    - Target account: 'clara.oswald' (e.g. privileged account)
    - Attack window: ~4 minutes
    - Attack attempts: 8 failed logins from 4 distinct synthetic IPs (password spraying)
    """
    random.seed(seed)
    events = generate_normal_traffic(start_time, count=80, seed=seed)

    attack_start = start_time + timedelta(minutes=45)
    target_username = "clara.oswald"
    attacker_ips = [
        "203.0.113.11",
        "203.0.113.12",
        "203.0.113.13",
        "203.0.113.14",
    ]

    attack_events = []
    current_time = attack_start
    attack_count = 8

    for i in range(attack_count):
        current_time += timedelta(seconds=random.randint(20, 30))
        src_ip = attacker_ips[i % len(attacker_ips)]
        attack_events.append(
            {
                "timestamp": _format_time(current_time),
                "source_ip": src_ip,
                "username": target_username,
                "event_type": "LOGIN",
                "status": "FAILURE",
            }
        )

    all_events = events + attack_events
    all_events.sort(key=lambda x: x["timestamp"])

    metadata = {
        "target_username": target_username,
        "attacker_ips": attacker_ips,
        "attack_start": _format_time(attack_start),
        "attack_count": attack_count,
        "expected_detection": "Username Targeting (>= 5 failures on same username in 5 min)",
    }
    return all_events, metadata


def generate_malformed_dataset() -> list[dict]:
    """Generate a dataset with deliberate flaws to test CSV validation.

    Flaws include:
    - Missing timestamp
    - Unparseable date ('INVALID_DATE')
    - Invalid IP address ('999.999.999.999')
    - Missing username (empty string)
    - Unknown event status ('PENDING')
    - Valid rows to ensure valid data is still retained
    """
    return [
        {
            "timestamp": "2026-10-29 08:00:00",
            "source_ip": "192.168.1.15",
            "username": "alex.turner",
            "event_type": "LOGIN",
            "status": "SUCCESS",
        },
        {  # Flaw: Bad timestamp
            "timestamp": "INVALID_TIMESTAMP_HERE",
            "source_ip": "192.168.1.20",
            "username": "beatrice.vance",
            "event_type": "LOGIN",
            "status": "FAILURE",
        },
        {  # Flaw: Empty timestamp
            "timestamp": "",
            "source_ip": "192.168.1.25",
            "username": "clara.oswald",
            "event_type": "LOGIN",
            "status": "FAILURE",
        },
        {  # Flaw: Invalid IP syntax
            "timestamp": "2026-10-29 08:05:00",
            "source_ip": "999.999.999.999",
            "username": "david.noble",
            "event_type": "LOGIN",
            "status": "FAILURE",
        },
        {  # Flaw: Blank username (should be defaulted to UNKNOWN)
            "timestamp": "2026-10-29 08:06:00",
            "source_ip": "10.0.0.42",
            "username": "",
            "event_type": "LOGIN",
            "status": "SUCCESS",
        },
        {  # Flaw: Non-standard status
            "timestamp": "2026-10-29 08:07:00",
            "source_ip": "10.0.0.42",
            "username": "elena.rostova",
            "event_type": "LOGIN",
            "status": "PENDING_MFA",
        },
        {  # Valid row
            "timestamp": "2026-10-29 08:08:00",
            "source_ip": "10.0.0.42",
            "username": "elena.rostova",
            "event_type": "LOGIN",
            "status": "SUCCESS",
        },
    ]


def _write_csv(file_path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    """Write list of dict rows to a CSV file."""
    file_path.parent.mkdir(parents=True, exist_ok=True)
    with open(file_path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def generate_all_datasets(output_dir: str = "data") -> dict[str, Path]:
    """Generate all 4 sample datasets and save them to the specified directory.

    Returns a dictionary mapping dataset names to their file paths.
    """
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    base_time = datetime(2026, 10, 29, 8, 0, 0)
    created_files = {}

    # 1. Normal traffic
    normal_data = generate_normal_traffic(base_time, count=120)
    normal_file = out_path / "sample_normal_traffic.csv"
    _write_csv(normal_file, normal_data, LOG_COLUMNS)
    created_files["normal"] = normal_file

    # 2. IP Brute-Force
    ip_bf_data, _ = generate_ip_bruteforce(base_time)
    ip_bf_file = out_path / "sample_ip_bruteforce.csv"
    _write_csv(ip_bf_file, ip_bf_data, LOG_COLUMNS)
    created_files["ip_bruteforce"] = ip_bf_file

    # 3. User Targeted
    user_data, _ = generate_user_targeted(base_time)
    user_file = out_path / "sample_user_targeted.csv"
    _write_csv(user_file, user_data, LOG_COLUMNS)
    created_files["user_targeted"] = user_file

    # 4. Malformed data
    malformed_data = generate_malformed_dataset()
    malformed_file = out_path / "sample_malformed.csv"
    _write_csv(malformed_file, malformed_data, LOG_COLUMNS)
    created_files["malformed"] = malformed_file

    return created_files


if __name__ == "__main__":
    print("Generating synthetic security log datasets...")
    files = generate_all_datasets("data")
    for name, path in files.items():
        print(f" -> Generated {name}: {path}")
    print("All datasets generated successfully!")

