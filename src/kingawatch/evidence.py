from kingawatch.timestamps import parse_timestamp


def collect_evidence(alert, events):
    """Collect failed login events associated with an alert."""

    source_ip = alert.get("source_ip")
    first_attempt = alert.get("first_attempt")
    last_attempt = alert.get("last_attempt")

    evidence = []

    for event in events:
        if (
            event.get("event_type") != "failed_login"
            or event.get("source_ip") != source_ip
        ):
            continue

        if first_attempt and last_attempt:
            timestamp = event.get("timestamp")

            try:
                event_time = parse_timestamp(timestamp)
                start = parse_timestamp(first_attempt)
                end = parse_timestamp(last_attempt)

                if not start <= event_time <= end:
                    continue

            except (ValueError, TypeError, AttributeError):
                continue

        evidence.append(event)

    return evidence
