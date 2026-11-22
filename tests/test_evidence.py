import unittest

from kingawatch.evidence import collect_evidence


class TestEvidence(unittest.TestCase):

    def test_collect_matching_failed_login_events(self):
        events = [
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.50",
                "username": "tonny",
                "raw": "Failed password for tonny"
            },
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.60",
                "username": "admin",
                "raw": "Failed password for admin"
            },
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.50",
                "username": "tonny",
                "raw": "Failed password for tonny"
            }
        ]

        alert = {
            "source_ip": "192.168.1.50",
            "failed_attempts": 2,
            "alert_type": "possible_brute_force"
        }

        evidence = collect_evidence(alert, events)

        self.assertEqual(len(evidence), 2)
        self.assertTrue(
            all(event["source_ip"] == "192.168.1.50"
                for event in evidence)
        )




    def test_no_matching_evidence(self):
        events = [
            {
                "event_type": "failed_login",
                "source_ip": "192.168.1.60"
            }
        ]

        alert = {
            "source_ip": "192.168.1.50"
        }

        evidence = collect_evidence(alert, events)

        self.assertEqual(evidence, [])




if __name__ == "__main__":
    unittest.main
