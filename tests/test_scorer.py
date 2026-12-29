import unittest

from kingawatch.scorer import calculate_risk


class TestScorer(unittest.TestCase):

    def test_low_risk(self):
        alert = {"failed_attempts": 5}

        result = calculate_risk(alert)

        self.assertEqual(result["risk_score"], 30)
        self.assertEqual(result["severity"], "low")

    def test_medium_risk(self):
        alert = {"failed_attempts": 12}

        result = calculate_risk(alert)

        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["severity"], "medium")

    def test_high_risk(self):

        alert = {"failed_attempts": 25}

        result = calculate_risk(alert)

        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["severity"], "high")


    def test_boundary_at_five_attempts(self):
        result = calculate_risk({"failed_attempts": 5})
        self.assertEqual(result["risk_score"], 30)
        self.assertEqual(result["severity"], "low")

    def test_negative_attempts(self):
        with self.assertRaises(ValueError):
            calculate_risk({"failed_attempts": -1})


    def test_spraying_below_five_usernames(self):
        result = calculate_risk({
            "alert_type": "possible_password_spraying",
            "distinct_usernames": 4
        })
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["severity"], "none")

    def test_spraying_five_usernames(self):
        result = calculate_risk({
            "alert_type": "possible_password_spraying",
            "distinct_usernames": 5
        })
        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["severity"], "medium")

    def test_spraying_nine_usernames(self):
        result = calculate_risk({
            "alert_type": "possible_password_spraying",
            "distinct_usernames": 9
        })
        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["severity"], "medium")

    def test_spraying_ten_usernames(self):
        result = calculate_risk({
            "alert_type": "possible_password_spraying",
            "distinct_usernames": 10
        })
        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["severity"], "high")

    def test_spraying_negative_usernames(self):
        with self.assertRaises(ValueError):
            calculate_risk({
                "alert_type": "possible_password_spraying",
                "distinct_usernames": -1
            })


    def test_spraying_custom_threshold_medium_risk(self):
        result = calculate_risk({
            "alert_type": "possible_password_spraying",
            "distinct_usernames": 3,
            "detection_threshold": 3
        })
        self.assertEqual(result["risk_score"], 60)
        self.assertEqual(result["severity"], "medium")

    def test_spraying_custom_threshold_high_risk(self):
        result = calculate_risk({
            "alert_type": "possible_password_spraying",
            "distinct_usernames": 16,
            "detection_threshold": 8
        })
        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["severity"], "high")

    def test_spraying_invalid_detection_threshold(self):
        with self.assertRaises(ValueError):
            calculate_risk({
                "alert_type": "possible_password_spraying",
                "distinct_usernames": 5,
                "detection_threshold": 0
            })

if __name__ == "__main__":
    unittest.main()


