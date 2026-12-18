import argparse
from kingawatch.investigator import find_alert_by_id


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

    args = parser.parse_args()

    alert = find_alert_by_id(args.alert_id, args.filepath)

    if alert is None:
        print("Alert not found.")
        return

    print("\n=== KINGAWATCH ALERT INVESTIGATION ===")
    print(f"Alert ID: {alert['alert_id']}")
    print(f"Timestamp: {alert['timestamp']}")
    print(f"Source IP: {alert['source_ip']}")
    print(f"Failed attempts: {alert['failed_attempts']}")
    print(f"Risk score: {alert['risk_score']}")
    print(f"Severity: {alert['severity']}")

    print("\n=== EVIDENCE ===")

    for event in alert.get("evidence", []):
        print(event)


if __name__ == "__main__":
    main()
