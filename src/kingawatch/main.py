from kingawatch.detector import detect_brute_force
from kingawatch.evidence import collect_evidence
from kingawatch.scorer import calculate_risk


def run_detection(events, threshold=5):
    """Run the KingaWatch detection pipeline."""

    alerts = detect_brute_force(events, threshold)

    for alert in alerts:
        evidence = collect_evidence(alert, events)
        alert["evidence"] = evidence

        risk = calculate_risk(alert)
        alert.update(risk)
    return alerts

