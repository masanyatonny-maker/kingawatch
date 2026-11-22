def collect_evidence(alert, events):
    """Collect failed login events associated with an alert."""

    source_ip = alert.get("source_ip")

    evidence = []

    for event in events:
        if (
            event.get("event_type") == "failed_login"
            and event.get("source_ip") == source_ip
        ):
            evidence.append(event)

    return evidence

