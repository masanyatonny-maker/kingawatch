import unittest
import tempfile
from pathlib import Path

from kingawatch.storage import save_alerts
from kingawatch.investigator import find_alert_by_id


class TestInvestigator(unittest.TestCase):

    def test_find_existing_alert(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"

            alert = {
                "alert_id": "alert-001",
                "source_ip": "192.168.1.50",
                "severity": "medium"
            }

            save_alerts([alert], filepath)

            result = find_alert_by_id("alert-001", filepath)

            self.assertEqual(result["source_ip"], "192.168.1.50")

    def test_alert_not_found(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"

            result = find_alert_by_id("unknown-id", filepath)

            self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
