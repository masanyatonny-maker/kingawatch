import unittest
import tempfile
from pathlib import Path

from kingawatch.storage import save_alerts, load_alerts


class TestStorage(unittest.TestCase):

    def test_save_and_load_alerts(self):
        alerts = [
            {"source_ip": "192.168.1.50", "failed_attempts": 12}
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"

            save_alerts(alerts, filepath)
            loaded_alerts = load_alerts(filepath)

            self.assertEqual(loaded_alerts, alerts)

    def test_preserve_existing_alerts(self):
        first_alert = [{"source_ip": "192.168.1.50"}]
        second_alert = [{"source_ip": "10.0.0.25"}]

        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"

            save_alerts(first_alert, filepath)
            save_alerts(second_alert, filepath)

            loaded_alerts = load_alerts(filepath)

            self.assertEqual(len(loaded_alerts), 2)
            self.assertEqual(loaded_alerts, first_alert + second_alert)


if __name__ == "__main__":
    unittest.main()
