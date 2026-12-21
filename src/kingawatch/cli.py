import argparse
from kingawatch.investigator import find_alert_by_id, investigate_alert_with_ai


def main():
    parser = argparse.ArgumentParser(
        description="KingaWatch Security Alert Investigation"
    )

    parser.add_argument(
        "--alert-id",
        required=True,
        help="Unique ID of the alert to investigate"
    )

    parser.add_argument(
        "--filepath",
        default="data/alerts.json",
        help="Path to the saved alerts file"
    )

    parser.add_argument(
        "--ai",
        action="store_true",
        help="Run local Ollama AI triage on the alert"
    )

    args = parser.parse_args()

    alert = find_alert_by_id(args.alert_id, args.filepath)

    if alert is None:
        print("Alert not found.")
        return

    print("\n=== KINGAWATCH ALERT INVESTIGATION ===")
    print(f"Alert ID: {alert.get('alert_id', args.alert_id)}")
    print(f"Timestamp: {alert.get('timestamp', 'N/A')}")
    print(f"Source IP: {alert['source_ip']}")
    print(f"Failed attempts: {alert['failed_attempts']}")
    print(f"Risk score: {alert['risk_score']}")
    print(f"Severity: {alert['severity']}")

    print("\n=== EVIDENCE ===")

    for event in alert.get("evidence", []):
        print(event)

    if args.ai:
        result = investigate_alert_with_ai(args.alert_id, args.filepath)
        ai = (result or {}).get("ai_analysis", {})
        false_pos = ai.get("likely_false_positive", ai.get("false_positive", "N/A"))
        checks = ai.get("recommended_checks") or ai.get("recommended_actions") or []

        print("\n=== AI TRIAGE ===")
        print(f"Summary: {ai.get('summary')}")
        if ai.get("severity"):
            print(f"AI Severity: {ai.get('severity')}")
        print(f"Likely false positive: {false_pos}")
        if ai.get("likely_cause"):
            print(f"Likely cause: {ai.get('likely_cause')}")
        for check in checks:
            print(f"- {check}")
        if ai.get("error"):
            print(f"Error: {ai.get('error')}")


if __name__ == "__main__":
    main()
