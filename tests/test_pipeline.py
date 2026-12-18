import unittest
import uuid
from datetime import datetime

from kingawatch.main import run_detection


class TestPipeline(unittest.TestCase):

    def test_complete_detection_pipeline(self):
        events = [
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.50",
                "username": "admin"
            }
            for _ in range(12)
        ]

        alerts = run_detection(events, storage_path="data/test_pipeline_alerts.json")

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


if __name__ == "__main__":
    unittest.main()

