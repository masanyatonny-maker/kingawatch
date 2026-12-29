from collections import Counter
from datetime import timedelta
from kingawatch.timestamps import parse_timestamp


def detect_brute_force(events, threshold=5):
    """Detect possible SSH brute-force attacks."""

    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    failed_attempts = Counter()

    for event in events:
        if event.get("event_type") == "failed_login":
            source_ip = event.get("source_ip")

            if source_ip:
                failed_attempts[source_ip] += 1

    alerts = []

    for source_ip, count in failed_attempts.items():
        if count >= threshold:
            alerts.append({
                "source_ip": source_ip,
                "failed_attempts": count,
                "alert_type": "possible_brute_force"
            })

    return alerts


def detect_time_based_brute_force(
    events,
    threshold=5,
    window_minutes=5
):
    """Detect repeated failed logins within a time window."""

    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("Window must be at least 1 minute")

    grouped_events = {}

    for event in events:
        if event.get("event_type") != "failed_login":
            continue

        source_ip = event.get("source_ip")
        timestamp = event.get("timestamp")

        if not source_ip or not timestamp:
            continue

        try:
            parsed_timestamp = parse_timestamp(timestamp)
        except (ValueError, TypeError, AttributeError):
            continue

        grouped_events.setdefault(source_ip, []).append(
            parsed_timestamp
        )

    alerts = []
    window = timedelta(minutes=window_minutes)

    for source_ip, timestamps in grouped_events.items():
        timestamps.sort()
        left = 0
        best_count = 0
        best_start = None
        best_end = None

        for right in range(len(timestamps)):
            while timestamps[right] - timestamps[left] > window:
                left += 1

            count = right - left + 1

            if count > best_count:
                best_count = count
                best_start = timestamps[left]
                best_end = timestamps[right]

        if best_count >= threshold:
            alerts.append({
                "source_ip": source_ip,
                "failed_attempts": best_count,
                "alert_type": "possible_brute_force",
                "detection_window_minutes": window_minutes,
                "first_attempt": best_start.isoformat(),
                "last_attempt": best_end.isoformat()
            })

    return alerts


def detect_password_spraying(
    events,
    threshold=5,
    window_minutes=10
):
    """Detect failed logins targeting multiple usernames."""

    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("Window must be at least 1 minute")

    grouped_events = {}

    for event in events:
        if event.get("event_type") != "failed_login":
            continue

        source_ip = event.get("source_ip")
        username = event.get("username")
        timestamp = event.get("timestamp")

        if not source_ip or not username or not timestamp:
            continue

        try:
            parsed_timestamp = parse_timestamp(timestamp)
        except (ValueError, TypeError, AttributeError):
            continue

        grouped_events.setdefault(source_ip, []).append(
            (parsed_timestamp, username)
        )

    alerts = []
    window = timedelta(minutes=window_minutes)

    for source_ip, attempts in grouped_events.items():
        attempts.sort(key=lambda attempt: attempt[0])

        left = 0
        username_counts = Counter()
        best_usernames = set()
        best_count = 0
        best_start = None
        best_end = None

        for right, (timestamp, username) in enumerate(attempts):
            username_counts[username] += 1

            while timestamp - attempts[left][0] > window:
                old_username = attempts[left][1]
                username_counts[old_username] -= 1

                if username_counts[old_username] == 0:
                    del username_counts[old_username]

                left += 1

            if len(username_counts) > len(best_usernames):
                best_usernames = set(username_counts)
                best_count = right - left + 1
                best_start = attempts[left][0]
                best_end = timestamp

        if len(best_usernames) >= threshold:
            alerts.append({
                "source_ip": source_ip,
                "failed_attempts": best_count,
                "distinct_usernames": len(best_usernames),
                "detection_threshold": threshold,
                "targeted_usernames": sorted(best_usernames),
                "alert_type": "possible_password_spraying",
                "detection_window_minutes": window_minutes,
                "first_attempt": best_start.isoformat(),
                "last_attempt": best_end.isoformat()
            })

    return alerts
