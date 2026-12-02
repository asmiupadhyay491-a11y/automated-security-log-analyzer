"""
detector.py - Threat Detection Engine for Authentication Logs.

This module analyzes cleaned security logs using sliding-window rules to detect:
1. IP Brute-Force: Repeated failed logins originating from the same source IP.
2. Username Targeted Brute-Force: Repeated failed logins targeting a specific username.
3. Distributed Account Targeting (Password Spraying): Repeated failed logins against a
   single username originating from multiple distinct source IPs.

Key Design Principles:
- Beginner-Friendly: Readable algorithms using standard Python data structures and Pandas.
- Configurable: Thresholds (failure count, time window) can be tuned by the user.
- Deduplication / Session Clustering: Group consecutive overlapping failure events into
  a single incident record to prevent alert fatigue.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import threading
from typing import Any, Optional
import pandas as pd


@dataclass
class SecurityAlert:
    """Represents a detected security threat / alert.

    Attributes:
        alert_id: Unique identifier for the alert (e.g. ALT-001).
        rule_name: Name of the detection rule triggered.
        severity: High, Medium, or Low based on attempt intensity.
        timestamp_start: Time of the first failed attempt in the burst.
        timestamp_end: Time of the last failed attempt in the burst.
        source_ip: Attacking IP address (or summary if multiple).
        username: Target username (or summary if multiple).
        failure_count: Number of failed login attempts in the incident.
        explanation: Plain-language summary explaining why the alert was fired.
    """

    alert_id: str
    rule_name: str
    severity: str
    timestamp_start: datetime
    timestamp_end: datetime
    source_ip: str
    username: str
    failure_count: int
    explanation: str

    def to_dict(self) -> dict:
        """Convert alert object to dictionary for DataFrame display and CSV export."""
        duration_seconds = max(
            0, int((self.timestamp_end - self.timestamp_start).total_seconds())
        )
        duration_str = f"{duration_seconds // 60}m {duration_seconds % 60}s"

        return {
            "Alert ID": self.alert_id,
            "Severity": self.severity,
            "Detection Rule": self.rule_name,
            "Source IP": self.source_ip,
            "Target User": self.username,
            "Failure Count": self.failure_count,
            "Start Time": self.timestamp_start.strftime("%Y-%m-%d %H:%M:%S"),
            "End Time": self.timestamp_end.strftime("%Y-%m-%d %H:%M:%S"),
            "Duration": duration_str,
            "Explanation": self.explanation,
        }


def _calculate_severity(failure_count: int, threshold: int) -> str:
    """Determine alert severity based on the number of failed attempts.

    Heuristic:
    - If failures >= 10: High
    - If failures between threshold and 9: Medium
    - If threshold was set lower (< 5) and failures < 5: Low
    """
    if failure_count >= 10:
        return "High"
    if failure_count >= 5:
        return "Medium"
    return "Low"


def _cluster_failures(
    event_list: list[dict], threshold: int, window_minutes: int
) -> list[list[dict]]:
    """Group continuous bursts of failure events into incident episodes.

    Algorithm Explanation:
    Instead of generating an alert for every single 5-minute sliding window (which causes
    alert fatigue when an attacker sends 10 requests in a row), this algorithm identifies
    the start of an attack burst and absorbs subsequent failures as long as the attack
    remains active (no gap > window_minutes).

    Steps:
    1. Sort the events chronologically.
    2. Check if there are at least `threshold` events in a `window_minutes` span.
    3. If yes, extend the burst forward until there is a lull (> window_minutes) in failures.
    4. Save the cluster of events and resume checking after this cluster.
    """
    if len(event_list) < threshold:
        return []

    # Sort strictly by timestamp
    sorted_events = sorted(event_list, key=lambda x: x["timestamp"])
    clusters = []
    window_delta = timedelta(minutes=window_minutes)

    i = 0
    n = len(sorted_events)

    while i <= n - threshold:
        # Check if the next `threshold` events fit inside `window_delta`
        start_time = sorted_events[i]["timestamp"]
        threshold_event_time = sorted_events[i + threshold - 1]["timestamp"]

        if threshold_event_time - start_time <= window_delta:
            # A burst has started! Now absorb any continuous trailing failures.
            burst = sorted_events[i : i + threshold]
            last_event_time = threshold_event_time
            curr = i + threshold

            while curr < n:
                next_time = sorted_events[curr]["timestamp"]
                # If next failure happens within window_delta of the previous event in this burst,
                # consider it part of the same continuous attack session.
                if next_time - last_event_time <= window_delta:
                    burst.append(sorted_events[curr])
                    last_event_time = next_time
                    curr += 1
                else:
                    break

            clusters.append(burst)
            # Advance search index past this active incident
            i = curr
        else:
            i += 1

    return clusters


def detect_ip_bruteforce(
    df: pd.DataFrame, threshold: int = 5, window_minutes: int = 5
) -> list[SecurityAlert]:
    """Rule 1: Detect repeated failed login attempts from the same source IP.

    Example: IP 198.51.100.45 fails 10 logins within 3 minutes.
    """
    if df.empty or "status" not in df.columns:
        return []

    # Filter only failed logins
    failures_df = df[df["status"] == "FAILURE"]
    if failures_df.empty:
        return []

    alerts: list[SecurityAlert] = []
    alert_counter = 1

    # Group by source IP
    for source_ip, group in failures_df.groupby("source_ip"):
        records = group.to_dict("records")
        clusters = _cluster_failures(records, threshold, window_minutes)

        for cluster in clusters:
            start_time = cluster[0]["timestamp"]
            end_time = cluster[-1]["timestamp"]
            count = len(cluster)
            severity = _calculate_severity(count, threshold)

            # Collect unique targeted users in this burst
            targeted_users = sorted(list({r["username"] for r in cluster}))
            user_summary = (
                targeted_users[0]
                if len(targeted_users) == 1
                else f"Multiple ({len(targeted_users)} users)"
            )

            duration_sec = int((end_time - start_time).total_seconds())
            duration_str = (
                f"{duration_sec}s"
                if duration_sec < 60
                else f"{duration_sec // 60}m {duration_sec % 60}s"
            )

            explanation = (
                f"Source IP '{source_ip}' triggered {count} failed logins in {duration_str} "
                f"(threshold: {threshold} in {window_minutes}m). Target(s): {user_summary}."
            )

            alert = SecurityAlert(
                alert_id=f"ALT-IP-{alert_counter:03d}",
                rule_name="IP Brute-Force",
                severity=severity,
                timestamp_start=start_time,
                timestamp_end=end_time,
                source_ip=str(source_ip),
                username=user_summary,
                failure_count=count,
                explanation=explanation,
            )
            alerts.append(alert)
            alert_counter += 1

    return alerts


def detect_user_targeted(
    df: pd.DataFrame, threshold: int = 5, window_minutes: int = 5
) -> list[SecurityAlert]:
    """Rule 2: Detect repeated failed login attempts targeting the same username.

    Distinguishes single-source attacks from distributed attacks (multiple IPs).
    """
    if df.empty or "status" not in df.columns:
        return []

    failures_df = df[df["status"] == "FAILURE"]
    if failures_df.empty:
        return []

    alerts: list[SecurityAlert] = []
    alert_counter = 1

    # Group by target username
    for username, group in failures_df.groupby("username"):
        records = group.to_dict("records")
        clusters = _cluster_failures(records, threshold, window_minutes)

        for cluster in clusters:
            start_time = cluster[0]["timestamp"]
            end_time = cluster[-1]["timestamp"]
            count = len(cluster)
            severity = _calculate_severity(count, threshold)

            # Check how many distinct source IPs participated in this burst
            distinct_ips = sorted(list({r["source_ip"] for r in cluster}))
            is_distributed = len(distinct_ips) > 1

            duration_sec = int((end_time - start_time).total_seconds())
            duration_str = (
                f"{duration_sec}s"
                if duration_sec < 60
                else f"{duration_sec // 60}m {duration_sec % 60}s"
            )

            if is_distributed:
                rule_name = "Distributed Account Targeting"
                ip_summary = f"Multiple ({len(distinct_ips)} IPs)"
                explanation = (
                    f"Account '{username}' was targeted by {count} failed logins from "
                    f"{len(distinct_ips)} distinct IPs in {duration_str} (Password Spraying)."
                )
            else:
                rule_name = "Username Targeted Brute-Force"
                ip_summary = str(distinct_ips[0])
                explanation = (
                    f"Account '{username}' had {count} consecutive failed logins from "
                    f"IP '{ip_summary}' in {duration_str}."
                )

            alert = SecurityAlert(
                alert_id=f"ALT-USER-{alert_counter:03d}",
                rule_name=rule_name,
                severity=severity,
                timestamp_start=start_time,
                timestamp_end=end_time,
                source_ip=ip_summary,
                username=str(username),
                failure_count=count,
                explanation=explanation,
            )
            alerts.append(alert)
            alert_counter += 1

    return alerts


def run_all_detections(
    df: pd.DataFrame, threshold: int = 5, window_minutes: int = 5
) -> list[SecurityAlert]:
    """Run all detection rules against the cleaned dataset and return combined alerts."""
    ip_alerts = detect_ip_bruteforce(
        df, threshold=threshold, window_minutes=window_minutes
    )
    user_alerts = detect_user_targeted(
        df, threshold=threshold, window_minutes=window_minutes
    )

    all_alerts = ip_alerts + user_alerts
    # Sort alerts by start time
    all_alerts.sort(key=lambda a: a.timestamp_start)

    # Renumber alerts cleanly with a unified ID prefix: ALT-001, ALT-002, etc.
    for idx, alert in enumerate(all_alerts, start=1):
        alert.alert_id = f"ALT-{idx:03d}"

    return all_alerts


def alerts_to_dataframe(alerts: list[SecurityAlert]) -> pd.DataFrame:
    """Convert list of SecurityAlert objects to a Pandas DataFrame."""
    if not alerts:
        return pd.DataFrame(
            columns=[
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
        )

    records = [alert.to_dict() for alert in alerts]
    return pd.DataFrame(records)


# ==========================================
# Phase 5: Real-Time Automated IP Blacklist Detector
# ==========================================

def parse_timestamp_to_epoch(ts: Optional[str | float | int | datetime] = None) -> float:
    """Parse various timestamp representations into a UTC Unix epoch float."""
    if ts is None:
        return datetime.now(timezone.utc).timestamp()
    if isinstance(ts, (int, float)):
        return float(ts)
    if isinstance(ts, datetime):
        return ts.replace(tzinfo=timezone.utc).timestamp() if ts.tzinfo is None else ts.timestamp()

    ts_str = str(ts).strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%z",
    ):
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            pass

    try:
        return float(ts_str)
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


class LiveFailureDetector:
    """
    Sliding-window failure detector for real-time automated IP blacklisting.

    Tracks failed LOGIN attempts from the live event ingestion stream.
    When a source IP accumulates >= threshold (default 5) failed logins within
    a rolling window (default 300 seconds / 5 minutes), it automatically
    registers the IP in the application blacklist and logs a firewall audit entry.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        window_seconds: int = 300,
        blacklist_duration_minutes: int = 60,
    ):
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.blacklist_duration_minutes = blacklist_duration_minutes
        # Keyed by (website_id, ip) for multi-tenant isolation; falls back to bare ip only when website_id is None
        self._failures: dict[Any, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    @staticmethod
    def _tracking_key(ip: str, website_id: Optional[int] = None) -> Any:
        """Build tenant-isolated failure tracking key."""
        clean_ip = ip.strip()
        if website_id is not None:
            return (int(website_id), clean_ip)
        return clean_ip

    def is_localhost(self, ip: str) -> bool:
        """Check if an IP address is a loopback/localhost address that should never be blocked."""
        clean = ip.strip().lower()
        if clean in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):
            return True
        try:
            addr = ipaddress.ip_address(clean)
            return addr.is_loopback
        except ValueError:
            return False

    def record_and_evaluate(
        self,
        source_ip: str,
        event_type: str,
        status: str,
        timestamp: Optional[str | float | int | datetime] = None,
        db_path: Optional[Path | str] = None,
        requesting_user_id: int = 1,
        company_id: Optional[int] = None,
        website_id: Optional[int] = None,
        connection_url: Optional[str] = None,
    ) -> tuple[bool, Optional[int], str]:
        """
        Record an incoming authentication event and check whether it triggers automated blacklisting.

        Rules:
        - Failure counters are tracked per (website_id, IP address) so two customer websites
          never interfere with one another's brute-force thresholds or blocks.
        - Only LOGIN events with status FAILURE count towards the threshold.
        - Successful logins, LOGOUT, and REGISTRATION events do NOT increment the count.
        - Localhost (127.0.0.1, ::1) is excluded from automated blacklisting during development.
        - Uses a rolling 5-minute window based on event timestamps.
        - When failures in window >= 5, triggers add_blocked_ip() (60 minutes) and records firewall audit
          scoped to (company_id, website_id).
        - Prevents duplicate active blacklist entries if already blocked for that website.

        Returns:
            (was_blocked, block_id, message)
        """
        clean_ip = source_ip.strip()
        clean_event = event_type.strip().upper()
        clean_status = status.strip().upper()

        # Rule 1: Only failed LOGIN events count
        if clean_event != "LOGIN" or clean_status != "FAILURE":
            return False, None, "Event does not contribute to failure count"

        # Rule 2: Exclude localhost
        if self.is_localhost(clean_ip):
            return False, None, "Localhost IP excluded from automated blacklisting"

        event_epoch = parse_timestamp_to_epoch(timestamp)
        track_key = self._tracking_key(clean_ip, website_id)

        with self._lock:
            # Maintain sliding window relative to the current event timestamp
            history = self._failures[track_key]
            history.append(event_epoch)
            window_start = event_epoch - self.window_seconds
            valid_failures = [t for t in history if window_start <= t <= event_epoch]
            if valid_failures:
                self._failures[track_key] = valid_failures
            else:
                self._failures.pop(track_key, None)

            # Memory Cleanup: Evict any other tracked entries whose failure history has fully expired
            stale_keys = [
                k for k, hist in self._failures.items()
                if k != track_key and not any(window_start <= t <= event_epoch for t in hist)
            ]
            for stale_key in stale_keys:
                self._failures.pop(stale_key, None)

            failure_count = len(valid_failures)

            if failure_count >= self.failure_threshold:
                from src.database import add_blocked_ip, is_ip_blacklisted

                # Check if already blacklisted for this website to prevent duplicate active entries
                is_blocked, details = is_ip_blacklisted(
                    clean_ip,
                    requesting_user_id=requesting_user_id,
                    db_path=db_path,
                    connection_url=connection_url,
                    company_id=company_id,
                    website_id=website_id,
                )
                if is_blocked:
                    return False, None, f"IP {clean_ip} is already actively blacklisted"

                # Trigger automated website-scoped blacklist (60 minutes default)
                reason = f"Automated block: {failure_count} failed login attempts within {self.window_seconds // 60} minutes"
                block_id = add_blocked_ip(
                    ip_address=clean_ip,
                    reason=reason,
                    severity="High",
                    blocked_by_user="Automated Security Analyzer",
                    duration_minutes=self.blacklist_duration_minutes,
                    requesting_user_id=requesting_user_id,
                    db_path=db_path,
                    connection_url=connection_url,
                    company_id=company_id,
                    website_id=website_id,
                )
                return True, block_id, reason

        return False, None, f"Failure recorded ({failure_count}/{self.failure_threshold} in window)"

    def get_failure_count(
        self,
        ip: str,
        at_time: Optional[float] = None,
        website_id: Optional[int] = None,
    ) -> int:
        """Return the current number of failures within the window for an IP (scoped by website_id)."""
        with self._lock:
            track_key = self._tracking_key(ip, website_id)
            history = self._failures.get(track_key, [])
            if not history:
                return 0
            ref_time = at_time if at_time is not None else datetime.now(timezone.utc).timestamp()
            window_start = ref_time - self.window_seconds
            valid = [t for t in history if window_start <= t <= ref_time]
            if not valid:
                self._failures.pop(track_key, None)
                return 0
            self._failures[track_key] = valid
            return len(valid)

    def cleanup_expired(self, current_time: Optional[float] = None) -> int:
        """
        Evict all tracked entries from memory whose recorded failures have expired.
        Returns the number of evicted keys.
        """
        ref_time = current_time if current_time is not None else datetime.now(timezone.utc).timestamp()
        window_start = ref_time - self.window_seconds
        evicted = 0
        with self._lock:
            stale_keys = [
                k for k, hist in self._failures.items()
                if not any(window_start <= t <= ref_time for t in hist)
            ]
            for stale_key in stale_keys:
                self._failures.pop(stale_key, None)
                evicted += 1
        return evicted

    def reset(self, ip: Optional[str] = None, website_id: Optional[int] = None):
        """Reset failure counts for a specific IP / (website_id, IP) or all tracked entries."""
        with self._lock:
            if ip and website_id is not None:
                self._failures.pop(self._tracking_key(ip, website_id), None)
            elif ip:
                clean_ip = ip.strip()
                matching = [
                    k for k in self._failures
                    if k == clean_ip or (isinstance(k, tuple) and len(k) == 2 and k[1] == clean_ip)
                ]
                for k in matching:
                    self._failures.pop(k, None)
            elif website_id is not None:
                wid = int(website_id)
                matching = [
                    k for k in self._failures
                    if isinstance(k, tuple) and len(k) == 2 and k[0] == wid
                ]
                for k in matching:
                    self._failures.pop(k, None)
            else:
                self._failures.clear()


