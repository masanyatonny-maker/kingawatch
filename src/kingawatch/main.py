import uuid
from datetime import datetime, timezone

from kingawatch.config_loader import load_rules
from kingawatch.correlator import correlate_alerts
from kingawatch.context_builder import build_detection_context
from kingawatch.detector import (
    detect_time_based_brute_force,
    detect_password_spraying
)
from kingawatch.evidence import collect_evidence
from kingawatch.scorer import calculate_risk
from kingawatch.normalizer import normalize_event
from kingawatch.storage import save_alerts


def run_detection(
    events,
    threshold=None,
    storage_path="data/alerts.json",
    window_minutes=None,
    config_path="config/rules.json"
):
    """Run the KingaWatch detection pipeline."""

    rules = load_rules(config_path)
    brute_force_rules = rules["brute_force"]
    spraying_rules = rules["password_spraying"]

    if threshold is None:
        threshold = brute_force_rules["threshold"]

    if window_minutes is None:
        window_minutes = brute_force_rules["window_minutes"]

    events = [normalize_event(event) for event in events]

    alerts = detect_time_based_brute_force(
        events,
        threshold=threshold,
        window_minutes=window_minutes
    )

    spraying_alerts = detect_password_spraying(
        events,
        threshold=spraying_rules["threshold"],
        window_minutes=spraying_rules["window_minutes"]
    )

    alerts.extend(spraying_alerts)

    for alert in alerts:
        alert["alert_id"] = str(uuid.uuid4())
        alert["timestamp"] = datetime.now(timezone.utc).isoformat()
        evidence = collect_evidence(alert, events)
        alert["evidence"] = evidence

        risk = calculate_risk(alert)
        alert.update(risk)

        alert["detection_context"] = build_detection_context(alert)

    correlate_alerts(alerts)

    save_alerts(alerts, storage_path)

    return alerts
