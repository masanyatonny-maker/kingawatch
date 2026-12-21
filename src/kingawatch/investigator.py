from kingawatch.storage import load_alerts


def find_alert_by_id(alert_id, filepath="data/alerts.json"):
    """Find a saved security alert by alert_id, source_ip, or list index."""
    alerts = load_alerts(filepath)

    for alert in alerts:
        if alert.get("alert_id") == alert_id:
            return alert

    for alert in alerts:
        if alert.get("source_ip") == alert_id:
            return alert

    if str(alert_id).isdigit():
        idx = int(alert_id)
        if 0 <= idx < len(alerts):
            return alerts[idx]

    return None


def investigate_alert_with_ai(alert_id, filepath="data/alerts.json", model=None):
    """Load an alert by ID/IP/index and run Ollama AI triage if found."""
    from kingawatch.ollama_analyzer import DEFAULT_MODEL, analyze_alert

    alert = find_alert_by_id(alert_id, filepath=filepath)
    if alert is None:
        return None

    return {
        "alert": alert,
        "ai_analysis": analyze_alert(alert, model=model or DEFAULT_MODEL),
    }
