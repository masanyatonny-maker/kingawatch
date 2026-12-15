import json
from pathlib import Path


def save_alerts(alerts, filepath="data/alerts.json"):
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)

    existing_alerts = load_alerts(filepath)
    all_alerts = existing_alerts + alerts

    with path.open("w", encoding="utf-8") as file:
        json.dump(all_alerts, file, indent=4)


def load_alerts(filepath="data/alerts.json"):
    path = Path(filepath)

    if not path.exists():
        return []

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)
