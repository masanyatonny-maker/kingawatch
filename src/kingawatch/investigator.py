from kingawatch.storage import load_alerts


def find_alert_by_id(alert_id, filepath="data/alerts.json"):
    """Find a saved security alert using its unique ID."""

    alerts = load_alerts(filepath)

    for alert in alerts:
        if alert.get("alert_id") == alert_id:
            return alert

    return None
