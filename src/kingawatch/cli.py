import argparse
import json
from pathlib import Path

from kingawatch.investigator import find_alert_by_id, investigate_alert_with_ai


def _write_json_report(output_path: Path, payload: dict) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="KingaWatch Security Alert Investigation"
    )
    parser.add_argument(
        "--alert-id",
        required=True,
        help="Unique ID, source IP, or index of the alert to investigate",
    )
    parser.add_argument(
        "--filepath",
        default="data/alerts.json",
        help="Path to the saved alerts file",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip local Ollama AI triage (AI runs by default)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Save alert and Ollama triage report to a JSON file",
    )
    args = parser.parse_args()

    alert = find_alert_by_id(args.alert_id, args.filepath)
    if not alert:
        print(f"Alert not found: {args.alert_id}")
        return

    print("=== ALERT ===")
    for key, value in alert.items():
        print(f"{key}: {value}")

    ai_analysis = None
    if not args.no_ai:
        result = investigate_alert_with_ai(args.alert_id, args.filepath)
        ai_analysis = (result or {}).get("ai_analysis", {})
        false_pos = ai_analysis.get(
            "likely_false_positive", ai_analysis.get("false_positive", "N/A")
        )
        checks = (
            ai_analysis.get("recommended_checks")
            or ai_analysis.get("recommended_actions")
            or []
        )
        print("\n=== AI TRIAGE ===")
        print(f"Summary: {ai_analysis.get('summary', 'N/A')}")
        print(f"Likely false positive: {false_pos}")
        print(f"Recommended checks: {checks}")

    if args.output:
        payload = {
            "alert": alert,
            "ai_analysis": ai_analysis,
            "model": "llama3.2:3b",
        }
        _write_json_report(args.output, payload)
        print(f"\nSaved report to {args.output}")


if __name__ == "__main__":
    main()
