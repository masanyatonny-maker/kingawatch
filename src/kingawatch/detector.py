from collections import Counter
from datetime import datetime, timedelta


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
            if isinstance(timestamp, datetime):
                parsed_timestamp = timestamp
            else:
                parsed_timestamp = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )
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

        for right in range(len(timestamps)):
            while timestamps[right] - timestamps[left] > window:
                left += 1

            count = right - left + 1

            if count >= threshold:
                alerts.append({
                    "source_ip": source_ip,
                    "failed_attempts": count,
                    "alert_type": "possible_brute_force",
                    "detection_window_minutes": window_minutes,
                    "first_attempt": timestamps[left].isoformat(),
                    "last_attempt": timestamps[right].isoformat()
                })
                break

    return alerts
