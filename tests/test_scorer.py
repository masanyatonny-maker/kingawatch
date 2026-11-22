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

if __name__ == "__main__":
    unittest.main()


