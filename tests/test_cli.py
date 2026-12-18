import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from io import StringIO

from kingawatch.cli import main
from kingawatch.storage import save_alerts


class TestCLI(unittest.TestCase):

    def test_alert_not_found(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"

            with patch("sys.argv", [
                "kingawatch",
                "--alert-id", "unknown-123",
                "--filepath", str(filepath)
            ]):
                with patch("sys.stdout", new_callable=StringIO) as output:
                    main()

            self.assertIn("Alert not found.", output.getvalue())


    def test_existing_alert(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"

            alert = {
                "alert_id": "alert-001",
                "timestamp": "2026-12-18T12:00:00+00:00",
                "source_ip": "192.168.1.50",
                "failed_attempts": 12,
                "risk_score": 60,
                "severity": "medium",
                "evidence": []
            }

            save_alerts([alert], filepath)

            with patch("sys.argv", [
                "kingawatch",
                "--alert-id", "alert-001",
                "--filepath", str(filepath)
            ]):
                with patch("sys.stdout", new_callable=StringIO) as output:
                    main()

            self.assertIn("192.168.1.50", output.getvalue())
            self.assertIn("Severity: medium", output.getvalue())


if __name__ == "__main__":
    unittest.main()
