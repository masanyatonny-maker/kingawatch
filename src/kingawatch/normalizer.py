def normalize_event(event):
    """Normalize an authentication event."""

    normalized = event.copy()

    normalized["source_ip"] = normalized.get("source_ip")

    if normalized["source_ip"] is None:
        normalized["status"] = "incomplete"
    else:
        normalized["status"] = "complete"

    return normalized 

