import json
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from kingawatch.main import run_detection


class TestPipeline(unittest.TestCase):

    def test_complete_detection_pipeline(self):
        start = datetime(2026, 1, 1, 12, 0)

        events = [
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.50",
                "username": "admin",
                "timestamp": (start + timedelta(seconds=i)).isoformat()
            }
            for i in range(12)
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            alerts = run_detection(
                events,
                storage_path=Path(tmpdir) / "alerts.json"
            )

        self.assertEqual(len(alerts), 1)

        alert = alerts[0]

        self.assertEqual(alert["source_ip"], "192.168.1.50")
        self.assertEqual(alert["failed_attempts"], 12)
        self.assertEqual(len(alert["evidence"]), 12)
        self.assertEqual(alert["risk_score"], 60)
        self.assertEqual(alert["severity"], "medium")
        self.assertTrue(uuid.UUID(alert["alert_id"]))
        timestamp = datetime.fromisoformat(alert["timestamp"])
        self.assertIsNotNone(timestamp.tzinfo)
        self.assertEqual(timestamp.utcoffset().total_seconds(), 0)

    def test_pipeline_uses_configured_rules(self):
        events = [
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.50",
                "timestamp": "2026-01-01T12:00:00"
            }
            for _ in range(4)
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "rules.json"
            storage_path = Path(tmpdir) / "alerts.json"

            config_path.write_text(json.dumps({
                "brute_force": {
                    "threshold": 4,
                    "window_minutes": 2
                },
                "password_spraying": {
                    "threshold": 5,
                    "window_minutes": 10
                }
            }))

            alerts = run_detection(
                events,
                storage_path=storage_path,
                config_path=config_path
            )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["detection_window_minutes"], 2)


    def test_complete_password_spraying_pipeline(self):
        start = datetime(2026, 1, 1, 12, 0)

        events = [
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.60",
                "username": username,
                "timestamp": (start + timedelta(seconds=i)).isoformat()
            }
            for i, username in enumerate(
                ["admin", "root", "ubuntu", "tonny", "guest"]
            )
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            storage_path = Path(tmpdir) / "alerts.json"

            alerts = run_detection(
                events,
                storage_path=storage_path
            )

            saved_alerts = json.loads(storage_path.read_text())

        spraying_alerts = [
            alert for alert in alerts
            if alert["alert_type"] == "possible_password_spraying"
        ]

        self.assertEqual(len(spraying_alerts), 1)

        alert = spraying_alerts[0]

        self.assertEqual(alert["source_ip"], "192.168.1.60")
        self.assertEqual(alert["distinct_usernames"], 5)
        self.assertEqual(len(alert["evidence"]), 5)
        self.assertEqual(alert["risk_score"], 60)
        self.assertEqual(alert["severity"], "medium")
        self.assertTrue(uuid.UUID(alert["alert_id"]))
        self.assertIn(alert, saved_alerts)

        brute_force = next(
            alert for alert in alerts
            if alert["alert_type"] == "possible_brute_force"
        )

        correlation_id = brute_force["correlation_id"]

        self.assertTrue(uuid.UUID(correlation_id))
        self.assertEqual(alert["correlation_id"], correlation_id)

        self.assertTrue(
            all(
                saved["correlation_id"] == correlation_id
                for saved in saved_alerts
            )
        )


if __name__ == "__main__":
    unittest.main()
