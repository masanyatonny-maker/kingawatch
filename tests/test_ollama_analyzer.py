import unittest
from unittest.mock import MagicMock, patch
import requests

from kingawatch import ollama_analyzer


SAMPLE_ALERT = {
    "source_ip": "192.168.1.50",
    "failed_attempts": 12,
    "alert_type": "brute_force",
    "risk_score": 60,
    "severity": "medium",
    "evidence": [],
}


class TestOllamaAnalyzer(unittest.TestCase):
    @patch("kingawatch.ollama_analyzer.requests.post", side_effect=requests.ConnectionError("Ollama offline"))
    def test_ollama_unavailable_returns_fallback(self, _mock_post):
        result = ollama_analyzer.analyze_alert(SAMPLE_ALERT)
        self.assertIsInstance(result, dict)
        self.assertTrue(result.get("error") or result.get("summary"))
        self.assertEqual(SAMPLE_ALERT["severity"], "medium")

    @patch("kingawatch.ollama_analyzer.requests.post")
    def test_malformed_json_does_not_crash(self, mock_post):
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"response": "{not valid json"}
        mock_post.return_value = resp

        result = ollama_analyzer.analyze_alert(SAMPLE_ALERT)
        self.assertIsInstance(result, dict)
        self.assertEqual(SAMPLE_ALERT["severity"], "medium")

    @patch("kingawatch.ollama_analyzer.requests.post")
    def test_ai_severity_does_not_mutate_alert(self, mock_post):
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"response": '{"severity": "critical", "summary": "Escalated"}'}
        mock_post.return_value = resp

        result = ollama_analyzer.analyze_alert(SAMPLE_ALERT)
        self.assertEqual(SAMPLE_ALERT["severity"], "medium")
        self.assertEqual(result.get("summary"), "Escalated")


if __name__ == "__main__":
    unittest.main()
