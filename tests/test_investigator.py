import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kingawatch.investigator import find_alert_by_id, investigate_alert_with_ai


class TestInvestigator(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.alerts_path = Path(self.tmpdir.name) / "alerts.json"
        sample = [
            {
                "alert_id": "ALT-001",
                "source_ip": "192.168.1.50",
                "failed_attempts": 12,
                "risk_score": 60,
                "severity": "medium",
                "evidence": [],
            }
        ]
        self.alerts_path.write_text(json.dumps(sample))

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_find_by_alert_id_source_ip_and_index(self):
        self.assertEqual(find_alert_by_id("ALT-001", self.alerts_path)["source_ip"], "192.168.1.50")
        self.assertEqual(find_alert_by_id("192.168.1.50", self.alerts_path)["alert_id"], "ALT-001")
        self.assertEqual(find_alert_by_id("0", self.alerts_path)["alert_id"], "ALT-001")
        self.assertIsNone(find_alert_by_id("missing", self.alerts_path))

    @patch("kingawatch.ollama_analyzer.analyze_alert")
    def test_investigate_alert_with_ai_preserves_alert(self, mock_analyze):
        mock_analyze.return_value = {"summary": "Mocked triage", "severity": "low"}
        result = investigate_alert_with_ai("192.168.1.50", filepath=self.alerts_path)
        self.assertIsNotNone(result)
        self.assertEqual(result["alert"]["severity"], "medium")
        self.assertEqual(result["ai_analysis"]["summary"], "Mocked triage")


if __name__ == "__main__":
    unittest.main()
