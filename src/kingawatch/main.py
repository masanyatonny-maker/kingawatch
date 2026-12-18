import uuid
from datetime import datetime, timezone

from kingawatch.detector import detect_brute_force
from kingawatch.evidence import collect_evidence
from kingawatch.scorer import calculate_risk
from kingawatch.normalizer import normalize_event
from kingawatch.storage import save_alerts


def run_detection(events, threshold=5, storage_path="data/alerts.json"):
    """Run the KingaWatch detection pipeline."""

    events = [normalize_event(event) for event in events]

    alerts = detect_brute_force(events, threshold)

    for alert in alerts:
        alert["alert_id"] = str(uuid.uuid4())
        alert["timestamp"] = datetime.now(timezone.utc).isoformat()
        evidence = collect_evidence(alert, events)
        alert["evidence"] = evidence

        risk = calculate_risk(alert)
        alert.update(risk)

    save_alerts(alerts, storage_path)

    return alerts
