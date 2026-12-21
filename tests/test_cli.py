import json
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from kingawatch.cli import main
from kingawatch.storage import save_alerts


SAMPLE_AI_RESULT = {
    "ai_analysis": {
        "summary": "Repeated SSH brute-force attempts",
        "likely_false_positive": False,
        "recommended_checks": ["Inspect auth.log", "Block IP if external"],
    }
}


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

            self.assertIn("Alert not found: unknown-123", output.getvalue())

    @patch("kingawatch.cli.investigate_alert_with_ai", return_value=SAMPLE_AI_RESULT)
    def test_existing_alert_runs_ollama_by_default(self, mock_ai):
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

            out = output.getvalue()
            self.assertIn("192.168.1.50", out)
            self.assertIn("severity: medium", out)
            self.assertIn("=== AI TRIAGE ===", out)
            mock_ai.assert_called_once_with("alert-001", str(filepath))

    @patch("kingawatch.cli.investigate_alert_with_ai")
    def test_no_ai_skips_ollama_triage(self, mock_ai):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"
            alert = {
                "alert_id": "alert-001",
                "source_ip": "192.168.1.50",
                "severity": "medium",
            }
            save_alerts([alert], filepath)

            with patch("sys.argv", [
                "kingawatch",
                "--alert-id", "alert-001",
                "--filepath", str(filepath),
                "--no-ai",
            ]):
                with patch("sys.stdout", new_callable=StringIO) as output:
                    main()

            self.assertNotIn("=== AI TRIAGE ===", output.getvalue())
            mock_ai.assert_not_called()

    @patch("kingawatch.cli.investigate_alert_with_ai", return_value=SAMPLE_AI_RESULT)
    def test_output_writes_json_report(self, _mock_ai):
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = Path(temp_dir) / "alerts.json"
            out_path = Path(temp_dir) / "reports" / "alert-001.json"
            alert = {
                "alert_id": "alert-001",
                "source_ip": "192.168.1.50",
                "severity": "medium",
            }
            save_alerts([alert], filepath)

            with patch("sys.argv", [
                "kingawatch",
                "--alert-id", "alert-001",
                "--filepath", str(filepath),
                "--output", str(out_path),
            ]):
                with patch("sys.stdout", new_callable=StringIO):
                    main()

            data = json.loads(out_path.read_text())
            self.assertEqual(data["alert"]["alert_id"], "alert-001")
            self.assertEqual(data["model"], "llama3.2:3b")
            self.assertIn("summary", data["ai_analysis"])


if __name__ == "__main__":
    unittest.main()
