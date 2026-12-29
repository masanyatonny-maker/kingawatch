import unittest

from kingawatch.context_builder import build_detection_context


class TestDetectionContext(unittest.TestCase):

    def test_brute_force_context(self):
        alert = {
            "alert_type": "possible_brute_force",
            "source_ip": "192.168.1.50",
            "failed_attempts": 5,
            "detection_window_minutes": 5,
            "first_attempt": "2026-12-29T10:00:00+00:00",
            "last_attempt": "2026-12-29T10:04:00+00:00"
        }

        context = build_detection_context(alert)

        self.assertEqual(
            context["rule_triggered"],
            "SSH brute-force detection"
        )
        self.assertIn("5 failed SSH login attempts", context["reason"])
        self.assertEqual(context["source_ip"], "192.168.1.50")

    def test_password_spraying_context(self):
        alert = {
            "alert_type": "possible_password_spraying",
            "source_ip": "192.168.1.60",
            "failed_attempts": 8,
            "targeted_usernames": ["admin", "root", "guest"],
            "detection_window_minutes": 10
        }

        context = build_detection_context(alert)

        self.assertEqual(
            context["rule_triggered"],
            "SSH password-spraying detection"
        )
        self.assertIn("3 usernames", context["reason"])
        self.assertEqual(
            context["targeted_usernames"],
            ["admin", "root", "guest"]
        )

    def test_unknown_alert_type(self):
        context = build_detection_context({
            "alert_type": "unknown_detection"
        })

        self.assertEqual(
            context["rule_triggered"],
            "unknown_detection"
        )
        self.assertIn("No explanation", context["reason"])


if __name__ == "__main__":
    unittest.main()
