import unittest

from kingawatch.correlator import correlate_alerts


class TestCorrelator(unittest.TestCase):

    def test_shared_evidence_links_alerts(self):
        event = {"source_ip": "192.168.1.50"}
        alerts = [
            {"source_ip": "192.168.1.50", "evidence": [event]},
            {"source_ip": "192.168.1.50", "evidence": [event]}
        ]

        correlate_alerts(alerts)

        self.assertIn("correlation_id", alerts[0])
        self.assertEqual(
            alerts[0]["correlation_id"],
            alerts[1]["correlation_id"]
        )

    def test_different_sources_are_not_linked(self):
        event = {"source_ip": "192.168.1.50"}
        alerts = [
            {"source_ip": "192.168.1.50", "evidence": [event]},
            {"source_ip": "192.168.1.60", "evidence": [event]}
        ]

        correlate_alerts(alerts)

        self.assertNotIn("correlation_id", alerts[0])
        self.assertNotIn("correlation_id", alerts[1])

    def test_duplicate_looking_events_are_not_shared(self):
        alerts = [
            {"source_ip": "192.168.1.50",
             "evidence": [{"username": "admin"}]},
            {"source_ip": "192.168.1.50",
             "evidence": [{"username": "admin"}]}
        ]

        correlate_alerts(alerts)

        self.assertNotIn("correlation_id", alerts[0])
        self.assertNotIn("correlation_id", alerts[1])

    def test_empty_evidence_is_not_linked(self):
        alerts = [
            {"source_ip": "192.168.1.50", "evidence": []},
            {"source_ip": "192.168.1.50", "evidence": []}
        ]

        correlate_alerts(alerts)

        self.assertNotIn("correlation_id", alerts[0])
        self.assertNotIn("correlation_id", alerts[1])


    def test_indirectly_connected_alerts_share_correlation_id(self):
        first = {"username": "admin"}
        second = {"username": "root"}

        alerts = [
            {"source_ip": "192.168.1.50", "evidence": [first]},
            {"source_ip": "192.168.1.50",
             "evidence": [first, second]},
            {"source_ip": "192.168.1.50", "evidence": [second]}
        ]

        correlate_alerts(alerts)

        self.assertEqual(
            len({alert["correlation_id"] for alert in alerts}),
            1
        )



if __name__ == "__main__":
    unittest.main()
