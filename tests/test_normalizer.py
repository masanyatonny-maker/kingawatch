import unittest

from kingawatch.normalizer import normalize_event


class TestNormalizer(unittest.TestCase):

    def test_missing_source_ip(self):
        event = {"username": "tonny"}

        result = normalize_event(event)

        self.assertIsNone(result["source_ip"])
        self.assertEqual(result["status"], "incomplete")

    def test_available_source_ip(self):
        event = {
            "username": "tonny",
            "source_ip": "192.168.1.50"
        }

        result = normalize_event(event)

        self.assertEqual(result["source_ip"], "192.168.1.50")
        self.assertEqual(result["status"], "complete")

    def test_original_event_unchanged(self):
        event = {"username": "tonny"}

        normalize_event(event)

        self.assertEqual(event, {"username": "tonny"})


if __name__ == "__main__":
    unittest.main()
